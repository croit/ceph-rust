// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! `librbd::Image` synchronous I/O exports (spec section 13, step S6):
//! `read`/`read2`, `write`/`write2`, `writesame`, `compare_and_write`,
//! `discard`, `write_zeroes`, `flush`, `invalidate_cache`,
//! `read_iterate`/`read_iterate2` and the `diff_iterate` family.
//!
//! Every one is a non-static member: the implicit `this` (the `Image`
//! object, one word: the C handle) comes first. A closed image
//! (`ctx == null`) answers -EINVAL (spec section 12). Bufferlist
//! arguments follow section 8: inputs walk the caller's segments
//! zero-copy (only the first `len` bytes), outputs replace the caller's
//! list contents with a fresh bufferptr and leave the list untouched on
//! every error.

use super::bufferlist::{self, Blist, fns_or_status};
use super::layout::Image;
use super::{guarded, image_ctx};
use crate::image_api::{
    Iovec, compare_and_write_vectored, rbd_diff_iterate, rbd_diff_iterate2, rbd_diff_iterate3,
    rbd_discard, rbd_flush, rbd_invalidate_cache, rbd_read_iterate, rbd_read_iterate2, rbd_read2,
    rbd_write_zeroes, rbd_writesame, write_vectored,
};
use core::ffi::{c_char, c_int, c_void};

type ReadIterateCallback = unsafe extern "C" fn(
    offset: u64,
    length: usize,
    buffer: *const c_char,
    arg: *mut c_void,
) -> c_int;

/// The iovecs of the first `len` bytes of `bl` (section 8 input walk).
unsafe fn write_iovecs(fns: &bufferlist::BufferFns, bl: *mut Blist, len: usize) -> Vec<Iovec> {
    unsafe { fns.segments(bl, len) }
        .into_iter()
        .map(|(base, size)| Iovec {
            iov_base: base as *mut c_void,
            iov_len: size,
        })
        .collect()
}

/// Common body of `read`/`read2` (section 8 output): zero-copy into a fresh
/// bufferptr, the caller's list replaced on success, untouched on error,
/// the bytes read returned.
unsafe fn read_body(
    ctx: *mut c_void,
    offset: u64,
    len: usize,
    bl: *mut Blist,
    op_flags: c_int,
) -> i64 {
    let fns = match fns_or_status() {
        Ok(fns) => fns,
        Err(status) => return status,
    };
    if len <= u32::MAX as usize {
        // One u32-sized bufferptr carries the whole read: the C core writes
        // into its storage directly (zero-copy).
        let mut fresh = unsafe { fns.fresh_ptr(len as u32) };
        let data = unsafe { fns.data(&fresh) };
        // SAFETY: `data` is valid for `len` bytes until the call returns;
        // `len == 0` allows the null storage.
        let read = unsafe { rbd_read2(ctx, offset, len, data.cast::<c_char>(), op_flags) };
        if read < 0 {
            // The caller's list is left untouched.
            unsafe { fns.release(&mut fresh) };
            return read as i64;
        }
        unsafe { bufferlist::replace_with_slice(fns, bl, &mut fresh, read as u32) };
        return read as i64;
    }
    // Beyond one u32-sized bufferptr: read contiguously, then build the
    // output list in u32-sized segments (the same observable contents).
    let mut buffer = vec![0u8; len];
    // SAFETY: `buffer` is valid for `len` bytes until the call returns.
    let read = unsafe {
        rbd_read2(
            ctx,
            offset,
            len,
            buffer.as_mut_ptr().cast::<c_char>(),
            op_flags,
        )
    };
    if read < 0 {
        return read as i64;
    }
    buffer.truncate(read as usize);
    unsafe { bufferlist::replace_from_contiguous(fns, bl, buffer.as_ptr(), buffer.len()) };
    read as i64
}

/// Common body of `write`/`write2` (section 8 input): the first `len` bytes
/// of `bl`, zero-copy into the vectored core with the operation flags.
unsafe fn write_body(
    ctx: *mut c_void,
    offset: u64,
    len: usize,
    bl: *mut Blist,
    op_flags: c_int,
) -> i64 {
    let fns = match fns_or_status() {
        Ok(fns) => fns,
        Err(status) => return status,
    };
    let have = unsafe { fns.length(bl) } as usize;
    if have < len {
        return -libc::EINVAL as i64;
    }
    let iovecs = unsafe { write_iovecs(fns, bl, len) };
    // SAFETY: the segments borrow the caller's list, which the synchronous
    // call keeps valid for its duration.
    (unsafe { write_vectored(ctx, offset, &iovecs, op_flags) }) as i64
}

/// `Image::read(uint64_t, size_t, bufferlist&)`: B-out rep; err: untouched;
/// returns the bytes read.
///
/// # Safety
/// `this` is a live `Image`; `bl` is a live `ceph::bufferlist`.
#[unsafe(export_name = "_ZN6librbd5Image4readEmmRN4ceph6buffer7v15_2_04listE")]
pub unsafe extern "C-unwind" fn image_read(
    this: *mut Image,
    offset: u64,
    len: usize,
    bl: *mut Blist,
) -> i64 {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || bl.is_null() {
        return -libc::EINVAL as i64;
    }
    guarded(-libc::EIO as i64, || unsafe {
        read_body(ctx, offset, len, bl, 0)
    })
}

/// `Image::read2(uint64_t, size_t, bufferlist&, int)`: B-out rep with
/// `op_flags`; err: untouched; returns the bytes read.
///
/// # Safety
/// As `image_read`; `op_flags` are the RADOS operation flags.
#[unsafe(export_name = "_ZN6librbd5Image5read2EmmRN4ceph6buffer7v15_2_04listEi")]
pub unsafe extern "C-unwind" fn image_read2(
    this: *mut Image,
    offset: u64,
    len: usize,
    bl: *mut Blist,
    op_flags: c_int,
) -> i64 {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || bl.is_null() {
        return -libc::EINVAL as i64;
    }
    guarded(-libc::EIO as i64, || unsafe {
        read_body(ctx, offset, len, bl, op_flags)
    })
}

/// `Image::write(uint64_t, size_t, bufferlist&)`: B-in;
/// `bl.length() < len` -> -EINVAL; first `len` bytes; vectored; returns the
/// bytes written.
///
/// # Safety
/// As `image_read`.
#[unsafe(export_name = "_ZN6librbd5Image5writeEmmRN4ceph6buffer7v15_2_04listE")]
pub unsafe extern "C-unwind" fn image_write(
    this: *mut Image,
    offset: u64,
    len: usize,
    bl: *mut Blist,
) -> i64 {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || bl.is_null() {
        return -libc::EINVAL as i64;
    }
    guarded(-libc::EIO as i64, || unsafe {
        write_body(ctx, offset, len, bl, 0)
    })
}

/// `Image::write2(uint64_t, size_t, bufferlist&, int)`: B-in as `write` with
/// `op_flags`.
///
/// # Safety
/// As `image_write`; `op_flags` are the RADOS operation flags.
#[unsafe(export_name = "_ZN6librbd5Image6write2EmmRN4ceph6buffer7v15_2_04listEi")]
pub unsafe extern "C-unwind" fn image_write2(
    this: *mut Image,
    offset: u64,
    len: usize,
    bl: *mut Blist,
    op_flags: c_int,
) -> i64 {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || bl.is_null() {
        return -libc::EINVAL as i64;
    }
    guarded(-libc::EIO as i64, || unsafe {
        write_body(ctx, offset, len, bl, op_flags)
    })
}

/// `Image::writesame(uint64_t, size_t, bufferlist&, int)`: B-in pattern;
/// empty pattern, `len % bl.length() != 0` or `len > INT_MAX` -> -EINVAL;
/// returns the bytes written.
///
/// # Safety
/// As `image_write`.
#[unsafe(export_name = "_ZN6librbd5Image9writesameEmmRN4ceph6buffer7v15_2_04listEi")]
pub unsafe extern "C-unwind" fn image_writesame(
    this: *mut Image,
    offset: u64,
    len: usize,
    bl: *mut Blist,
    op_flags: c_int,
) -> i64 {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || bl.is_null() {
        return -libc::EINVAL as i64;
    }
    guarded(-libc::EIO as i64, || {
        let fns = match fns_or_status() {
            Ok(fns) => fns,
            Err(status) => return status,
        };
        let pattern_len = unsafe { fns.length(bl) } as usize;
        if pattern_len == 0 || !len.is_multiple_of(pattern_len) || len > i32::MAX as usize {
            return -libc::EINVAL as i64;
        }
        let segments = unsafe { fns.segments(bl, pattern_len) };
        // The pattern is the whole list: one segment is passed through
        // zero-copy, several are coalesced once (the pattern, small in
        // practice).
        let (pattern, temp) = if segments.len() == 1 {
            (segments[0].0, None)
        } else {
            let mut buffer = vec![0u8; pattern_len];
            let mut cursor = 0usize;
            for (base, size) in &segments {
                unsafe {
                    core::ptr::copy_nonoverlapping(*base, buffer.as_mut_ptr().add(cursor), *size);
                };
                cursor += *size;
            }
            (buffer.as_ptr(), Some(buffer))
        };
        // SAFETY: the pattern bytes are valid until the call returns (the
        // caller's segments, or the local buffer).
        let rc = unsafe {
            rbd_writesame(
                ctx,
                offset,
                len,
                pattern.cast::<c_char>(),
                pattern_len,
                op_flags,
            )
        };
        drop(temp);
        rc as i64
    })
}

/// `Image::compare_and_write(uint64_t, size_t, bufferlist&, bufferlist&,
/// uint64_t*, int)`: B-in x2; either list shorter than `len` -> -EINVAL;
/// `mismatch_off` is set only on a mismatch (-EILSEQ) to the image-absolute
/// offset of the first differing byte (doc/spec/rustyrbd/cxx-abi.md Note S7
/// CAW). Returns the bytes written.
///
/// # Safety
/// As `image_write`; `mismatch_off` is null or writable for one `uint64_t`.
#[unsafe(export_name = "_ZN6librbd5Image17compare_and_writeEmmRN4ceph6buffer7v15_2_04listES5_Pmi")]
pub unsafe extern "C-unwind" fn image_compare_and_write(
    this: *mut Image,
    offset: u64,
    len: usize,
    cmp_bl: *mut Blist,
    bl: *mut Blist,
    mismatch_off: *mut u64,
    op_flags: c_int,
) -> i64 {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || cmp_bl.is_null() || bl.is_null() {
        return -libc::EINVAL as i64;
    }
    guarded(-libc::EIO as i64, || unsafe {
        let fns = match fns_or_status() {
            Ok(fns) => fns,
            Err(status) => return status,
        };
        let cmp_have = fns.length(cmp_bl) as usize;
        let rep_have = fns.length(bl) as usize;
        if cmp_have < len || rep_have < len {
            return -libc::EINVAL as i64;
        }
        let comparison = write_iovecs(fns, cmp_bl, len);
        let replacement = write_iovecs(fns, bl, len);
        let mut core_mismatch = 0u64;
        // SAFETY: the segments borrow the caller's lists, which the
        // synchronous call keeps valid for its duration.
        let rc = compare_and_write_vectored(
            ctx,
            offset,
            &comparison,
            &replacement,
            &mut core_mismatch,
            op_flags,
        );
        if rc == -libc::EILSEQ as isize && !mismatch_off.is_null() {
            // The core's `core_mismatch` is already the image-absolute offset
            // of the first differing byte (doc/spec/rustyrbd/cxx-abi.md Note
            // S7 CAW); it is published as-is.
            mismatch_off.write(core_mismatch);
        }
        rc as i64
    })
}

/// `Image::discard(uint64_t, uint64_t)`: W; `len > INT_MAX` -> -EINVAL (the
/// C core's bound).
///
/// # Safety
/// `this` is a live `Image`.
#[unsafe(export_name = "_ZN6librbd5Image7discardEmm")]
pub unsafe extern "C-unwind" fn image_discard(this: *mut Image, offset: u64, len: u64) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_discard(ctx, offset, len) })
}

/// `Image::write_zeroes(uint64_t, size_t, int, int)`: W; returns the bytes
/// written.
///
/// # Safety
/// `this` is a live `Image`; `zero_flags` and `op_flags` are the pinned
/// flag words.
#[unsafe(export_name = "_ZN6librbd5Image12write_zeroesEmmii")]
pub unsafe extern "C-unwind" fn image_write_zeroes(
    this: *mut Image,
    offset: u64,
    len: usize,
    zero_flags: c_int,
    op_flags: c_int,
) -> i64 {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL as i64;
    }
    guarded(-libc::EIO as i64, || unsafe {
        rbd_write_zeroes(ctx, offset, len, zero_flags, op_flags) as i64
    })
}

/// `Image::flush()`: W.
///
/// # Safety
/// `this` is a live `Image`.
#[unsafe(export_name = "_ZN6librbd5Image5flushEv")]
pub unsafe extern "C-unwind" fn image_flush(this: *mut Image) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_flush(ctx) })
}

/// `Image::invalidate_cache()`: W.
///
/// # Safety
/// `this` is a live `Image`.
#[unsafe(export_name = "_ZN6librbd5Image16invalidate_cacheEv")]
pub unsafe extern "C-unwind" fn image_invalidate_cache(this: *mut Image) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_invalidate_cache(ctx) })
}

/// `Image::read_iterate(uint64_t, size_t, cb, void*)`: W; returns the bytes
/// read.
///
/// # Safety
/// `this` is a live `Image`; `cb` is a live callback and `arg` valid for the
/// call.
#[unsafe(export_name = "_ZN6librbd5Image12read_iterateEmmPFimmPKcPvES3_")]
pub unsafe extern "C-unwind" fn image_read_iterate(
    this: *mut Image,
    offset: u64,
    len: usize,
    cb: *mut c_void,
    arg: *mut c_void,
) -> i64 {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || cb.is_null() {
        return -libc::EINVAL as i64;
    }
    // SAFETY: the C++ callback signature is the pinned C signature on LP64.
    let cb = unsafe { core::mem::transmute::<*mut c_void, ReadIterateCallback>(cb) };
    guarded(-libc::EIO as i64, || unsafe {
        rbd_read_iterate(ctx, offset, len, cb, arg)
    })
}

/// `Image::read_iterate2(uint64_t, uint64_t, cb, void*)`: W; 0 on success
/// (the C core already folds a positive total to 0, spec section 9).
///
/// # Safety
/// As `image_read_iterate`.
#[unsafe(export_name = "_ZN6librbd5Image13read_iterate2EmmPFimmPKcPvES3_")]
pub unsafe extern "C-unwind" fn image_read_iterate2(
    this: *mut Image,
    offset: u64,
    len: u64,
    cb: *mut c_void,
    arg: *mut c_void,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || cb.is_null() {
        return -libc::EINVAL;
    }
    // SAFETY: As `image_read_iterate`.
    let cb = unsafe { core::mem::transmute::<*mut c_void, ReadIterateCallback>(cb) };
    guarded(-libc::EIO, || unsafe {
        rbd_read_iterate2(ctx, offset, len, cb, arg)
    })
}

/// `Image::diff_iterate(char const*, uint64_t, uint64_t, cb, void*)`: W; a
/// null snapshot name is the beginning of time.
///
/// # Safety
/// `this` is a live `Image`; `fromsnapname` is null or NUL-terminated;
/// `cb` is a live callback and `arg` valid for the call.
#[unsafe(export_name = "_ZN6librbd5Image12diff_iterateEPKcmmPFimmiPvES3_")]
pub unsafe extern "C-unwind" fn image_diff_iterate(
    this: *mut Image,
    fromsnapname: *const c_char,
    offset: u64,
    len: u64,
    cb: *mut c_void,
    arg: *mut c_void,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || cb.is_null() {
        return -libc::EINVAL;
    }
    // The C core takes the callback as a pointer and reinterprets it as the
    // pinned signature (identical on LP64).
    guarded(-libc::EIO, || unsafe {
        rbd_diff_iterate(ctx, fromsnapname, offset, len, cb, arg)
    })
}

/// `Image::diff_iterate2(char const*, uint64_t, uint64_t, bool, bool, cb,
/// void*)`: W.
///
/// # Safety
/// As `image_diff_iterate`.
#[unsafe(export_name = "_ZN6librbd5Image13diff_iterate2EPKcmmbbPFimmiPvES3_")]
pub unsafe extern "C-unwind" fn image_diff_iterate2(
    this: *mut Image,
    fromsnapname: *const c_char,
    offset: u64,
    len: u64,
    include_parent: bool,
    whole_object: bool,
    cb: *mut c_void,
    arg: *mut c_void,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || cb.is_null() {
        return -libc::EINVAL;
    }
    // As `image_diff_iterate`: the callback is passed through as a pointer.
    guarded(-libc::EIO, || unsafe {
        rbd_diff_iterate2(
            ctx,
            fromsnapname,
            offset,
            len,
            u8::from(include_parent),
            u8::from(whole_object),
            cb,
            arg,
        )
    })
}

/// `Image::diff_iterate3(uint64_t, uint64_t, uint64_t, unsigned int, cb,
/// void*)`: W; the C core rejects unknown flag bits.
///
/// # Safety
/// `this` is a live `Image`; `flags` are the pinned `RBD_DIFF_ITERATE_FLAG_*`
/// bits; `cb` is a live callback and `arg` valid for the call.
#[unsafe(export_name = "_ZN6librbd5Image13diff_iterate3EmmmjPFimmiPvES1_")]
pub unsafe extern "C-unwind" fn image_diff_iterate3(
    this: *mut Image,
    from_snap_id: u64,
    offset: u64,
    len: u64,
    flags: u32,
    cb: *mut c_void,
    arg: *mut c_void,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || cb.is_null() {
        return -libc::EINVAL;
    }
    // As `image_diff_iterate`: the callback is passed through as a pointer.
    guarded(-libc::EIO, || unsafe {
        rbd_diff_iterate3(ctx, from_snap_id, offset, len, flags, cb, arg)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One live-looking `Image`: its `ctx` is non-null so the wrappers reach
    /// the bufferlist/argument checks; the word is never dereferenced because
    /// every call is refused before the core (the buffer functions are absent
    /// in a unit test, the handles are not real).
    fn live_image() -> *mut Image {
        static STORAGE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0x1234);
        STORAGE.as_ptr().cast::<Image>()
    }

    /// Closed-image (ctx null) argument checks: every S6 method takes the
    /// implicit `this` first and answers -EINVAL before touching any other
    /// argument (spec section 12).
    #[test]
    fn s6_methods_take_this_first_and_check_the_handle() {
        let closed = core::ptr::null_mut::<Image>();
        let this = live_image();
        let mut bl_storage = [0u64; 4];
        let bl = bl_storage.as_mut_ptr().cast::<Blist>();
        let name = c"s6test".as_ptr();
        let mut mismatch = 0u64;
        unsafe {
            assert_eq!(image_read(closed, 0, 0, bl), -libc::EINVAL as i64);
            assert_eq!(image_read2(closed, 0, 0, bl, 0), -libc::EINVAL as i64);
            assert_eq!(image_write(closed, 0, 0, bl), -libc::EINVAL as i64);
            assert_eq!(image_write2(closed, 0, 0, bl, 0), -libc::EINVAL as i64);
            assert_eq!(image_writesame(closed, 0, 0, bl, 0), -libc::EINVAL as i64);
            assert_eq!(
                image_compare_and_write(closed, 0, 0, bl, bl, &mut mismatch, 0),
                -libc::EINVAL as i64
            );
            assert_eq!(image_discard(closed, 0, 0), -libc::EINVAL);
            assert_eq!(image_write_zeroes(closed, 0, 0, 0, 0), -libc::EINVAL as i64);
            assert_eq!(image_flush(closed), -libc::EINVAL);
            assert_eq!(image_invalidate_cache(closed), -libc::EINVAL);
            assert_eq!(
                image_read_iterate(closed, 0, 0, this.cast(), core::ptr::null_mut()),
                -libc::EINVAL as i64
            );
            assert_eq!(
                image_read_iterate2(closed, 0, 0, this.cast(), core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_diff_iterate(closed, name, 0, 0, this.cast(), core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_diff_iterate2(
                    closed,
                    name,
                    0,
                    0,
                    true,
                    false,
                    this.cast(),
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                image_diff_iterate3(closed, 0, 0, 0, 0, this.cast(), core::ptr::null_mut()),
                -libc::EINVAL
            );
            // A null `this` is refused the same way.
            let null_this = core::ptr::null_mut::<Image>();
            assert_eq!(image_read(null_this, 0, 0, bl), -libc::EINVAL as i64);
            assert_eq!(image_write(null_this, 0, 0, bl), -libc::EINVAL as i64);
            assert_eq!(image_discard(null_this, 0, 4096), -libc::EINVAL);
            assert_eq!(image_flush(null_this), -libc::EINVAL);
        }
        // No export wrote through the 8-byte object: guard word intact.
        assert_eq!(unsafe { *bl_storage.as_ptr() }, 0);
    }

    /// Null bufferlists and null callbacks are refused before the core.
    #[test]
    fn s6_null_bufferlists_and_callbacks() {
        let this = live_image();
        let name = c"s6test".as_ptr();
        let mut mismatch = 0u64;
        unsafe {
            assert_eq!(
                image_read(this, 0, 0, core::ptr::null_mut()),
                -libc::EINVAL as i64
            );
            assert_eq!(
                image_read2(this, 0, 0, core::ptr::null_mut(), 0),
                -libc::EINVAL as i64
            );
            assert_eq!(
                image_write(this, 0, 0, core::ptr::null_mut()),
                -libc::EINVAL as i64
            );
            assert_eq!(
                image_write2(this, 0, 0, core::ptr::null_mut(), 0),
                -libc::EINVAL as i64
            );
            assert_eq!(
                image_writesame(this, 0, 0, core::ptr::null_mut(), 0),
                -libc::EINVAL as i64
            );
            assert_eq!(
                image_compare_and_write(
                    this,
                    0,
                    0,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    &mut mismatch,
                    0
                ),
                -libc::EINVAL as i64
            );
            // Null callbacks: the argument checks precede the core.
            assert_eq!(
                image_read_iterate(this, 0, 0, core::ptr::null_mut(), core::ptr::null_mut()),
                -libc::EINVAL as i64
            );
            assert_eq!(
                image_read_iterate2(this, 0, 0, core::ptr::null_mut(), core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_diff_iterate(
                    this,
                    name,
                    0,
                    0,
                    core::ptr::null_mut(),
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                image_diff_iterate2(
                    this,
                    name,
                    0,
                    0,
                    false,
                    true,
                    core::ptr::null_mut(),
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                image_diff_iterate3(
                    this,
                    1,
                    0,
                    0,
                    0,
                    core::ptr::null_mut(),
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
        }
    }

    /// A live handle without the librados buffer exports answers -ENOSYS for
    /// the bufferlist methods and leaves every out untouched (spec section 3).
    #[test]
    fn s6_bufferlist_methods_need_the_loaded_librados() {
        let this = live_image();
        let mut bl_storage = [0u64; 4];
        let bl = bl_storage.as_mut_ptr().cast::<Blist>();
        let mut mismatch = 0xA5A5u64;
        unsafe {
            assert_eq!(image_read(this, 0, 4096, bl), -libc::ENOSYS as i64);
            assert_eq!(image_write(this, 0, 4096, bl), -libc::ENOSYS as i64);
            assert_eq!(image_writesame(this, 0, 4096, bl, 0), -libc::ENOSYS as i64);
            assert_eq!(
                image_compare_and_write(this, 0, 4096, bl, bl, &mut mismatch, 0),
                -libc::ENOSYS as i64
            );
        }
        assert_eq!(mismatch, 0xA5A5, "the mismatch out is untouched on -ENOSYS");
        assert_eq!(
            unsafe { *bl_storage.as_ptr() },
            0,
            "the list is untouched on -ENOSYS"
        );
    }
}
