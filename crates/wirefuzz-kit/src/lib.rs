// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Shared prelude of the wire-fuzz robustness tests (`crates/*/tests/wirefuzz.rs`): the case-count
//! config, the mutation strategies over a valid encoding, the arbitrary-byte strategies and the
//! counting global allocator that bounds a decode's allocation. Test-only, never shipped.

use denc::types::{EntityName, UTime};
use proptest::prelude::*;

/// Case count: 256 by default, `WIREFUZZ_CASES` raises it for long runs.
pub fn cases() -> u32 {
    std::env::var("WIREFUZZ_CASES")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&n| n > 0)
        .unwrap_or(256)
}

/// The proptest! blocks below all share this case-count config.
pub fn cfg() -> ProptestConfig {
    ProptestConfig::with_cases(cases())
}

/// Counting global allocator (W3): a decoder must not allocate more than a bound proportional
/// to the input (no length-field-driven huge `Vec::with_capacity`). Tracks peak live bytes for
/// the whole test binary; [`baseline`] re-arms it right before the decode under test so only the
/// decode's own growth is measured (the 1 MiB slack covers concurrent tests' transient
/// allocations in this process).
pub mod allocs {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    // Per-thread counters: the decoders run on the calling thread, so the measurement sees only the decode under
    // test, never the allocations of tests running in parallel threads (no noise, no re-runs). `const` thread
    // locals with `Cell` need no allocation, so the allocator can use them.
    thread_local! {
        static LIVE: Cell<i64> = const { Cell::new(0) };
        static PEAK: Cell<i64> = const { Cell::new(0) };
    }

    #[derive(Debug)]
    pub struct Counting;

    fn bump(delta: i64) {
        // `try_with`: allocations during thread-local teardown are simply not counted
        let _ = LIVE.try_with(|live| {
            let now = live.get() + delta;
            live.set(now);
            let _ = PEAK.try_with(|peak| peak.set(peak.get().max(now)));
        });
    }

    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let p = unsafe { System.alloc(layout) };
            if !p.is_null() {
                bump(layout.size() as i64);
            }
            p
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            unsafe { System.dealloc(ptr, layout) };
            bump(-(layout.size() as i64));
        }
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            let p = unsafe { System.realloc(ptr, layout, new_size) };
            if !p.is_null() {
                bump(new_size as i64 - layout.size() as i64);
            }
            p
        }
    }

    /// W3 bound, measured once around one decode on this thread: the growth of live heap memory during the decode
    /// (peak live bytes minus the live total right before it) must stay `<= 64 * input_len + 1 MiB`. A decoder that
    /// sizes an allocation from an untrusted length field instead of the remaining input fails deterministically.
    pub fn measure<F: FnMut()>(input_len: usize, what: &str, mut decode: F) {
        let bound = 64 * input_len + 1024 * 1024;
        let base = LIVE.with(Cell::get);
        PEAK.with(|peak| peak.set(base));
        decode();
        let growth = usize::try_from(PEAK.with(Cell::get) - base).unwrap_or(0);
        assert!(
            growth <= bound,
            "{what}: live heap growth {growth} B during one decode exceeds 64 * {input_len} B + 1 MiB"
        );
    }
}

/// Arbitrary bytes, biased short (decoders must fail fast, not grind).
pub fn bytes() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(any::<u8>(), 0..2048)
}

pub fn u8s(n: usize) -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(any::<u8>(), 0..n)
}

/// Extreme values written into a u32 length field.
#[derive(Clone, Copy, Debug)]
pub enum LenExtreme {
    Zero,
    Max,
    IMin,
    MinusOne,
    PlusOne,
}

/// One local mutation of a valid encoding.
#[derive(Clone, Copy, Debug)]
pub enum Mutation {
    Flip(usize, u8),
    Delete(usize),
    Insert(usize, u8),
    Len(usize, LenExtreme),
}

pub fn mutation() -> impl Strategy<Value = Mutation> {
    prop_oneof!(
        (0usize..512, any::<u8>()).prop_map(|(p, b)| Mutation::Flip(p, b)),
        (0usize..512).prop_map(Mutation::Delete),
        (0usize..=512, any::<u8>()).prop_map(|(p, b)| Mutation::Insert(p, b)),
        (0usize..512, 0..5usize).prop_map(|(p, i)| {
            Mutation::Len(
                p,
                match i {
                    0 => LenExtreme::Zero,
                    1 => LenExtreme::Max,
                    2 => LenExtreme::IMin,
                    3 => LenExtreme::MinusOne,
                    _ => LenExtreme::PlusOne,
                },
            )
        })
    )
}

pub fn apply(enc: &[u8], m: &Mutation) -> Vec<u8> {
    let mut v = enc.to_vec();
    match m {
        Mutation::Flip(p, b) => {
            if !v.is_empty() {
                let i = *p % v.len();
                v[i] = *b;
            }
        }
        Mutation::Delete(p) => {
            if *p < v.len() {
                v.remove(*p);
            }
        }
        Mutation::Insert(p, b) => v.insert((*p).min(v.len()), *b),
        Mutation::Len(p, x) if v.len() >= 4 => {
            let p = (*p).min(v.len() - 4);
            let cur = u32::from_le_bytes(v[p..p + 4].try_into().unwrap());
            let val = match x {
                LenExtreme::Zero => 0,
                LenExtreme::Max => u32::MAX,
                LenExtreme::IMin => i32::MIN as u32,
                LenExtreme::MinusOne => cur.wrapping_sub(1),
                LenExtreme::PlusOne => cur.wrapping_add(1),
            };
            v[p..p + 4].copy_from_slice(&val.to_le_bytes());
        }
        _ => {}
    }
    v
}

/// A `utime_t` from any seconds/nanoseconds pair (normalization is the codec's contract, not the strategy's).
pub fn utime() -> impl Strategy<Value = UTime> {
    (any::<u32>(), any::<u32>()).prop_map(|(sec, nsec)| UTime::new(sec, nsec))
}

pub fn entity_name() -> impl Strategy<Value = EntityName> {
    (any::<u8>(), any::<i64>()).prop_map(|(ty, num)| EntityName::new(ty, num))
}
