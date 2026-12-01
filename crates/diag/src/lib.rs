// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH

//! Panic-free stderr diagnostics for Ceph client libraries.
//!
//! `diag!` writes one formatted line to stderr and drops the write on error.
//! It never panics, even when stderr is closed or returns EPIPE, which would
//! abort a `panic = "abort"` client library loaded into a foreign host
//! (QEMU, tools). Output is byte-identical to `eprintln!`.

mod rate;
pub use rate::Rate;

/// Nanoseconds of `CLOCK_MONOTONIC`: the clock the owner loops book their
/// sleeps in. `None` when the platform call fails or the platform has no such
/// clock.
pub fn monotonic_ns() -> Option<u64> {
    #[cfg(unix)]
    {
        let mut time: libc::timespec = unsafe { std::mem::zeroed() };
        // SAFETY: `time` is a live, writable `timespec` and the clock is valid.
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) } != 0 {
            return None;
        }
        u64::try_from(time.tv_sec)
            .ok()?
            .checked_mul(1_000_000_000)?
            .checked_add(u64::try_from(time.tv_nsec).ok()?)
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// Emit one diagnostic line to stderr, ignoring a failed write.
///
/// Output is byte-identical to `eprintln!`; a failed write (e.g. EPIPE when
/// the host process closed stderr) is dropped instead of panicking.
#[macro_export]
macro_rules! diag {
    ($($arg:tt)*) => {{
        let _ = ::std::io::Write::write_fmt(
            &mut ::std::io::stderr().lock(),
            format_args!("{}\n", format_args!($($arg)*)),
        );
    }};
}

#[cfg(test)]
mod tests {
    #[test]
    fn diag_writes_line() {
        diag!("hello {}", 42);
        diag!("plain");
    }
}
