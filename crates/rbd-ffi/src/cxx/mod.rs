// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! librbd C++ ABI layer over the C core (doc/spec/rustyrbd/cxx-abi.md).
//!
//! The profile builds only on Linux and only with `panic = "unwind"`; the
//! stock layouts are mirrored in [layout] with const asserts and compared
//! against the pinned header by `internal/rustyrbd/cxx-layout-probe.sh`.
#[cfg(not(target_os = "linux"))]
compile_error!("librbd-cxx requires Linux");

gnucxx::cxx_unwind_profile_guard!();

pub use rados_provider::bufferlist;
pub mod completion;
pub mod image_aio;
pub mod image_info;
pub mod image_io;
pub mod image_lifecycle;
pub mod image_maint;
pub mod image_meta;
pub mod image_mirror;
pub mod image_snap;
pub mod image_watch;
pub mod layout;
pub mod options;
pub mod rbd_group;
pub mod rbd_image;
pub mod rbd_migration;
pub mod rbd_mirror;
pub mod rbd_pool;
pub mod virtuals;

use core::ffi::{CStr, c_char, c_int, c_void};
use rustyrados::diag;
use std::panic::{AssertUnwindSafe, catch_unwind};

/// Run one export body; a Rust panic (never a foreign exception, which
/// `catch_unwind` does not catch) becomes `fallback` (spec section 11).
pub(crate) fn guarded<R>(fallback: R, body: impl FnOnce() -> R) -> R {
    catch_unwind(AssertUnwindSafe(body)).unwrap_or(fallback)
}

/// The bytes of a NUL-terminated C string owned by the C core.
///
/// # Safety
/// `p` is a live, NUL-terminated C string.
pub(crate) unsafe fn cstr_bytes<'a>(p: *mut c_char) -> &'a [u8] {
    unsafe { CStr::from_ptr(p.cast_const()).to_bytes() }
}

/// The length of a NUL-terminated buffer, bounded by `bytes`.
fn cstr_len(bytes: &[u8]) -> usize {
    bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len())
}

/// Two-phase read of one in/out-size string getter: probe the required
/// length with a null buffer (the core reports it through `size` and returns
/// `probe_status`), then read into a buffer of exactly that length, so the
/// capacity the core sees is the real buffer capacity. A value that grows
/// between the probe and the read is re-read at the reported length instead
/// of returning `-ERANGE`.
pub(crate) fn string_probe<F>(get: F, probe_status: c_int) -> Result<Vec<u8>, c_int>
where
    F: FnMut(*mut c_char, *mut usize) -> c_int,
{
    string_growing(get, 0, Some(probe_status))
}

/// Two-phase read of one in/out-size string getter whose core refuses a null
/// output buffer (it answers -EINVAL instead of the required length, as
/// `rbd_pool_metadata_get` does): probe with a one-byte buffer, grow to the
/// reported length, read again.
pub(crate) fn string_probe_nonnull<F>(get: F) -> Result<Vec<u8>, c_int>
where
    F: FnMut(*mut c_char, *mut usize) -> c_int,
{
    string_growing(get, 1, None)
}

/// One round of a probe-then-read getter.
pub(crate) enum ReadRound<T> {
    /// The core accepted the capacity it was given.
    Done(T),
    /// The core reported `-ERANGE` and the capacity the collection now needs.
    Grow(usize),
}

/// Growth rounds taken after the first attempt. One round covers the race this
/// driver exists for: the collection grew between the probe and the read, which
/// the single retry of the `list2` pattern already handled. Two more cover a
/// second and a third concurrent creation landing in the same window, which a
/// snapshot scheduler or a mirror snapshot can do. A collection that keeps
/// growing is reported instead of spinning.
const MAX_GROWTH_ROUNDS: usize = 3;

/// Drive one capacity-carrying C getter until it accepts the capacity it is
/// given.
///
/// The pinned C getters answer `-ERANGE` plus the capacity the collection now
/// needs. Stock C++ methods fill their containers in one call and never observe
/// this window, so a body re-runs the getter at the reported capacity instead of
/// handing the transient error to the application. `round` runs one attempt and
/// answers `Grow(needed)` when the core asked for more.
///
/// A resolved read is bounded: the reported capacity must grow every round (the
/// getter contract provides it, and a repeat would spin forever) and at most
/// [MAX_GROWTH_ROUNDS] growths are taken. Past that the application gets the
/// core's `-ERANGE` and the event is logged.
pub(crate) fn probe_rounds<T>(
    operation: &str,
    mut round: impl FnMut() -> Result<ReadRound<T>, c_int>,
) -> Result<T, c_int> {
    let mut reported = 0usize;
    let mut growths = 0usize;
    loop {
        match round()? {
            ReadRound::Done(value) => return Ok(value),
            ReadRound::Grow(needed) => {
                if needed <= reported {
                    // The core asks for the capacity it just rejected; the
                    // getter contract forbids it and the loop would spin.
                    return Err(-libc::EIO);
                }
                if growths == MAX_GROWTH_ROUNDS {
                    diag!(
                        "WARNING {operation} capacity kept growing after {MAX_GROWTH_ROUNDS} retries; reporting -ERANGE"
                    );
                    return Err(-libc::ERANGE);
                }
                growths += 1;
                reported = needed;
            }
        }
    }
}

/// One completed capacity-carrying read.
pub(crate) struct Filled<T> {
    /// The buffer the core filled, sized to the capacity of the last round.
    pub(crate) entries: Vec<T>,
    /// The count the core reported for the last round.
    pub(crate) count: usize,
    /// The core's last non-negative status (the item count for the entries
    /// whose C entry point returns it).
    pub(crate) status: c_int,
}

/// Read one `(out array, in/out capacity)` C getter: start at `initial`
/// entries (zero passes the null pointer, the list entry points' convention for
/// their probe) and grow on `-ERANGE` to the count the core reports. The filled
/// buffer, the reported count and the last status are handed back so the body
/// converts and frees the way its row of the spec requires.
pub(crate) fn read_growing<T: Clone>(
    operation: &str,
    initial: usize,
    empty: T,
    mut get: impl FnMut(*mut T, &mut usize) -> c_int,
) -> Result<Filled<T>, c_int> {
    let mut capacity = initial;
    probe_rounds(operation, || {
        let mut entries = vec![empty.clone(); capacity];
        let mut count = capacity;
        let pointer = if capacity == 0 {
            core::ptr::null_mut()
        } else {
            entries.as_mut_ptr()
        };
        let status = get(pointer, &mut count);
        if status == -libc::ERANGE {
            capacity = count;
            return Ok(ReadRound::Grow(count));
        }
        if status < 0 {
            return Err(status);
        }
        Ok(ReadRound::Done(Filled {
            entries,
            count,
            status,
        }))
    })
}

/// The shared string read of [string_probe] and [string_probe_nonnull]: the
/// first round probes (null buffer at capacity zero when `probe_status` is set,
/// a one-byte buffer otherwise) and every later round reads the bytes, growing
/// while the core answers `-ERANGE`. The result never includes the NUL.
fn string_growing<F>(
    mut get: F,
    initial: usize,
    probe_status: Option<c_int>,
) -> Result<Vec<u8>, c_int>
where
    F: FnMut(*mut c_char, *mut usize) -> c_int,
{
    let mut capacity = initial;
    let mut probe = probe_status;
    let filled = probe_rounds("string getter", || {
        let mut buffer = vec![0u8; capacity];
        let mut reported = capacity;
        let pointer = if capacity == 0 {
            core::ptr::null_mut()
        } else {
            buffer.as_mut_ptr().cast::<c_char>()
        };
        let status = get(pointer, &mut reported);
        if let Some(accepted) = probe.take() {
            // The probe reports the required length through `size`; its status
            // is one of `accepted` (or a success) unless the core failed.
            if status < 0 && status != accepted {
                return Err(status);
            }
            if reported <= capacity {
                // Without room for the NUL there is nothing to read.
                return Err(-libc::EIO);
            }
            capacity = reported;
            return Ok(ReadRound::Grow(reported));
        }
        if status == -libc::ERANGE {
            capacity = reported;
            return Ok(ReadRound::Grow(reported));
        }
        if status < 0 {
            return Err(status);
        }
        // A success must report at least the NUL and never more than the
        // buffer the core was given.
        if reported == 0 || reported > capacity {
            return Err(-libc::EIO);
        }
        Ok(ReadRound::Done(Filled {
            entries: buffer,
            count: reported,
            status,
        }))
    })?;
    Ok(filled.entries[..filled.count - 1].to_vec())
}

/// Read one fixed-capacity string getter into a `CAP`-byte buffer; the core
/// receives the real capacity.
pub(crate) fn string_fixed<const CAP: usize, F>(get: F) -> Result<Vec<u8>, c_int>
where
    F: FnOnce(*mut c_char, usize) -> c_int,
{
    let mut buffer = [0u8; CAP];
    let rc = get(buffer.as_mut_ptr().cast::<c_char>(), CAP);
    if rc < 0 {
        return Err(rc);
    }
    Ok(buffer[..cstr_len(&buffer)].to_vec())
}

/// A `CStr`-required input: the bytes plus a terminating NUL; an interior NUL
/// would be truncated silently by the core, so it is -EINVAL (spec section 9).
pub(crate) fn cstr_input(bytes: &[u8]) -> Result<Vec<u8>, c_int> {
    if bytes.contains(&0) {
        return Err(-libc::EINVAL);
    }
    let mut input = Vec::with_capacity(bytes.len() + 1);
    input.extend_from_slice(bytes);
    input.push(0);
    Ok(input)
}

/// The first pointer word of a foreign object argument (spec section 5): the
/// `rados_ioctx_t` of a `librados::IoCtx&`, the `rbd_image_t` of a
/// `librbd::Image&`, the `pc` of an `AioCompletion&`. Null in, null out.
pub(crate) unsafe fn first_word(p: *const std::ffi::c_void) -> *mut std::ffi::c_void {
    if p.is_null() {
        std::ptr::null_mut()
    } else {
        unsafe { *(p.cast::<*mut std::ffi::c_void>()) }
    }
}

/// The C handle of a live `Image`, null when `this` is null or closed
/// (`ctx == null`, spec section 12).
///
/// # Safety
/// `this` is null or a live `Image`.
pub(crate) unsafe fn image_ctx(this: *const layout::Image) -> *mut std::ffi::c_void {
    if this.is_null() {
        std::ptr::null_mut()
    } else {
        unsafe { (*this).ctx }
    }
}

/// C trampoline for `ProgressContext::update_progress` (spec section 10):
/// vtable slot 2 as seen from the app object's vptr. A non-zero return
/// aborts the operation, as in C. We never call slot 0 or 1: the app owns
/// the object's lifetime.
pub(crate) unsafe extern "C-unwind" fn update_progress_trampoline(
    offset: u64,
    total: u64,
    context: *mut c_void,
) -> c_int {
    let vtable = unsafe { *context.cast::<*const c_void>() };
    let slot = unsafe { *vtable.cast::<*const c_void>().add(2) };
    let update = unsafe {
        core::mem::transmute::<
            *const c_void,
            unsafe extern "C-unwind" fn(*mut c_void, u64, u64) -> c_int,
        >(slot)
    };
    unsafe { update(context, offset, total) }
}

/// The C progress callback of one `ProgressContext&`: the vtable trampoline
/// with the app object as data; `None` disables the callback and the
/// operation proceeds (spec section 12).
///
/// # Safety
/// `pctx` is null or an app-owned `ProgressContext` that outlives the call.
pub(crate) unsafe fn progress_callback(
    pctx: *mut layout::ProgressContext,
) -> Option<unsafe extern "C" fn(u64, u64, *mut c_void) -> c_int> {
    if pctx.is_null() {
        None
    } else {
        Some(unsafe {
            core::mem::transmute::<
                unsafe extern "C-unwind" fn(u64, u64, *mut c_void) -> c_int,
                unsafe extern "C" fn(u64, u64, *mut c_void) -> c_int,
            >(update_progress_trampoline)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_GROWTH_ROUNDS, read_growing};

    /// A C getter whose collection grows between the probe and the read grows
    /// its reported count by one and answers `-ERANGE`; the driver must re-read
    /// at the reported count and succeed with every entry instead of handing
    /// the transient `-ERANGE` to the application.
    #[test]
    fn a_growing_collection_is_reread_at_the_reported_capacity() {
        const ROWS: [u8; 3] = [11, 22, 33];
        let mut calls = 0usize;
        let filled = read_growing("test list", 0, 0u8, |pointer, capacity| {
            calls += 1;
            *capacity = ROWS.len();
            if calls == 1 || pointer.is_null() {
                return -libc::ERANGE;
            }
            unsafe { core::ptr::copy_nonoverlapping(ROWS.as_ptr(), pointer, ROWS.len()) };
            0
        })
        .expect("the grown read succeeds");
        assert_eq!(calls, 2, "probe plus one read at the reported count");
        assert_eq!(filled.entries, ROWS);
        assert_eq!(filled.count, ROWS.len());
        assert_eq!(filled.status, 0);
    }

    /// A collection that keeps growing is bounded: the driver logs and reports
    /// the core's `-ERANGE` after [MAX_GROWTH_ROUNDS] growths instead of looping.
    #[test]
    fn a_collection_that_keeps_growing_is_bounded() {
        let mut calls = 0usize;
        let result = read_growing("test list", 0, 0u8, |_pointer, capacity| {
            calls += 1;
            *capacity += 1;
            -libc::ERANGE
        });
        assert_eq!(result.err(), Some(-libc::ERANGE));
        assert_eq!(calls, MAX_GROWTH_ROUNDS + 1);
    }

    /// A core that answers `-ERANGE` without reporting a larger capacity breaks
    /// the getter contract; the driver refuses it instead of spinning.
    #[test]
    fn a_probe_without_growth_is_refused() {
        let result = read_growing("test list", 0, 0u8, |_pointer, capacity| {
            *capacity = 0;
            -libc::ERANGE
        });
        assert_eq!(result.err(), Some(-libc::EIO));
    }
}
