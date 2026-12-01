// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The test binary's allocator and heap counter (one `#[global_allocator]` per binary).
//!
//! The daemon allocates from mimalloc; `CHURN_ALLOC=system` switches this binary to the system allocator for the A/B
//! (`churn_rss`). [`live`] counts the net live heap bytes the calling thread allocated and [`peak`] its high-water mark:
//! every test of this binary runs on its own thread (and under nextest in its own process), so a reading is exactly the
//! allocations of the test that takes it - what the process-wide counter of the two separate targets measured before the
//! modules shared one binary (`churn_rss` held a module lock for it, `helper_budget` was alone in its process).
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicU8, Ordering};

thread_local! {
    /// Net live heap bytes this thread allocated (const-init, no destructor: safe to touch from the allocator).
    static LIVE: Cell<usize> = const { Cell::new(0) };
    /// High-water mark of [`LIVE`] on this thread.
    static PEAK: Cell<usize> = const { Cell::new(0) };
}

/// Live heap bytes the calling thread holds.
pub(crate) fn live() -> usize {
    LIVE.with(Cell::get)
}

/// High-water mark of [`live`] since the thread started or since [`reset_peak`].
pub(crate) fn peak() -> usize {
    PEAK.with(Cell::get)
}

/// Start a measured window at the current [`live`]: a growth is `peak() - live()`.
pub(crate) fn reset_peak() {
    let live = live();
    PEAK.with(|p| p.set(live));
}

/// True when the process allocates from mimalloc (the daemon's allocator; `CHURN_ALLOC=system` picks the system one).
pub(crate) fn is_mimalloc() -> bool {
    inner() == 1
}

fn add(n: usize) {
    let live = LIVE.with(|l| {
        let v = l.get() + n;
        l.set(v);
        v
    });
    PEAK.with(|p| {
        if live > p.get() {
            p.set(live);
        }
    });
}

fn sub(n: usize) {
    LIVE.with(|l| l.set(l.get().saturating_sub(n)));
}

/// Inner allocator, chosen at the first allocation (1 = mimalloc, 2 = system).
static INNER: AtomicU8 = AtomicU8::new(0);

unsafe extern "C" {
    fn getenv(name: *const std::ffi::c_char) -> *const std::ffi::c_char;
}

fn inner() -> u8 {
    match INNER.load(Ordering::Relaxed) {
        0 => {
            // SAFETY: NUL-terminated name; getenv does not allocate (no re-entry into this allocator).
            let v = unsafe { getenv(c"CHURN_ALLOC".as_ptr()) };
            // SAFETY: getenv returns NULL or a NUL-terminated string.
            let system = !v.is_null() && unsafe { std::ffi::CStr::from_ptr(v) } == c"system";
            let pick = if system { 2 } else { 1 };
            match INNER.compare_exchange(0, pick, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => pick,
                Err(won) => won,
            }
        }
        x => x,
    }
}

/// The binary's global allocator: the inner allocator plus the per-thread heap counter.
pub(crate) struct Counted;

unsafe impl GlobalAlloc for Counted {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        // SAFETY: forwarded contract.
        let p = unsafe {
            match inner() {
                1 => mimalloc::MiMalloc.alloc(l),
                _ => System.alloc(l),
            }
        };
        if !p.is_null() {
            add(l.size());
        }
        p
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        // SAFETY: forwarded contract.
        let p = unsafe {
            match inner() {
                1 => mimalloc::MiMalloc.alloc_zeroed(l),
                _ => System.alloc_zeroed(l),
            }
        };
        if !p.is_null() {
            add(l.size());
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        sub(l.size());
        // SAFETY: forwarded contract (same inner allocator as the allocation: fixed at the first call).
        unsafe {
            match inner() {
                1 => mimalloc::MiMalloc.dealloc(p, l),
                _ => System.dealloc(p, l),
            }
        }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        // SAFETY: forwarded contract.
        let q = unsafe {
            match inner() {
                1 => mimalloc::MiMalloc.realloc(p, l, n),
                _ => System.realloc(p, l, n),
            }
        };
        if !q.is_null() {
            if n >= l.size() {
                add(n - l.size());
            } else {
                sub(l.size() - n);
            }
        }
        q
    }
}
