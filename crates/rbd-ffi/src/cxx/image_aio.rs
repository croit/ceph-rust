// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! `librbd::Image` asynchronous I/O exports (spec section 13, step S7):
//! `aio_write`/`aio_write2`, `aio_read`/`aio_read2`, `aio_discard`,
//! `aio_writesame`, `aio_write_zeroes`, `aio_compare_and_write`,
//! `aio_flush` and `poll_io_events`.
//!
//! Every one is a non-static member: the implicit `this` (the `Image`
//! object, one word: the C handle) comes first, and the `RBD::AioCompletion*`
//! argument is resolved to its C handle (`pc`) with one first-word read. The
//! bufferlist arguments follow section 8: inputs walk the caller's segments
//! zero-copy and RETAIN one `ptr(const ptr&)` reference per used segment so
//! the caller may mutate or destroy its list after submit; the retained
//! references are held in the completion finisher (spec section 7) and
//! released when the operation completes. Reads fill the caller's list in the
//! finisher, before the callback; on error the list is untouched.
use super::bufferlist::{self, Blist, Retained};
use super::layout::{AioCompletion, Image};
use super::{first_word, guarded, image_ctx};
use crate::aio_completion::submit_with_finisher;
use crate::image_api::{
    Iovec, aio_write_vectored, rbd_aio_compare_and_writev, rbd_aio_discard, rbd_aio_flush,
    rbd_aio_read2, rbd_aio_write_zeroes, rbd_aio_writesame, rbd_poll_io_events,
};
use core::ffi::{c_char, c_int, c_void};

/// The C completion handle of a `AioCompletion*`: its `pc` word (the shared
/// `Completion`), null for a null wrapper or a failed constructor.
///
/// # Safety
/// `comp` is null or a live wrapper.
unsafe fn completion_handle(comp: *mut AioCompletion) -> *mut c_void {
    unsafe { first_word(comp.cast::<c_void>()) }
}

/// The iovec descriptors of the retained segments (the payload is passed
/// through zero-copy; the caller's references keep it valid until completion).
fn iovecs(segments: &[(*const u8, usize)]) -> Vec<Iovec> {
    segments
        .iter()
        .map(|&(base, size)| Iovec {
            iov_base: base as *mut c_void,
            iov_len: size,
        })
        .collect()
}

/// Common body of `aio_write`/`aio_write2` (section 8 input, retained): the
/// first `len` bytes of `bl`, zero-copy into the vectored AIO core with the
/// operation flags; the retained references are released by the finisher once
/// the write consumed the data.
unsafe fn aio_write_body(
    ctx: *mut c_void,
    offset: u64,
    len: usize,
    bl: *mut Blist,
    comp: *mut AioCompletion,
    op_flags: c_int,
) -> c_int {
    let fns = match bufferlist::fns_or_status() {
        Ok(fns) => fns,
        Err(status) => return status as c_int,
    };
    let have = unsafe { fns.length(bl) } as usize;
    if have < len {
        return -libc::EINVAL;
    }
    let (retained, segments) = unsafe { fns.retained_segments(bl, len) };
    let iovecs = iovecs(&segments);
    let completion = unsafe { completion_handle(comp) };
    // The finisher holds the retained references until the write completes
    // (the release happens when its captures drop, before the callback).
    let finisher: Box<dyn FnOnce(&mut isize) + Send> = Box::new(move |_result| {
        drop(retained);
    });
    unsafe {
        submit_with_finisher(completion, finisher, || {
            aio_write_vectored(ctx, offset, &iovecs, op_flags, completion)
        })
    }
}

/// The bytes the core can deliver for a read of `len` at `offset` of an image
/// of `image_size`: the request is clipped to the image end, so only that much
/// storage is needed (spec 3.1).
fn clipped_read_length(offset: u64, len: usize, image_size: u64) -> usize {
    (len as u64).min(image_size.saturating_sub(offset)) as usize
}

/// Common body of `aio_read`/`aio_read2` (section 8 output): zero-copy into a
/// fresh bufferptr sized to the clipped result; the finisher replaces the
/// caller's list with the bytes read before the callback, and leaves it
/// untouched on every error.
unsafe fn aio_read_body(
    ctx: *mut c_void,
    offset: u64,
    len: usize,
    bl: *mut Blist,
    comp: *mut AioCompletion,
    op_flags: c_int,
) -> c_int {
    let fns = match bufferlist::fns_or_status() {
        Ok(fns) => fns,
        Err(status) => return status as c_int,
    };
    let completion = unsafe { completion_handle(comp) };
    let mut image_size = 0u64;
    let size_status = unsafe { crate::image_api::rbd_get_size(ctx, &mut image_size) };
    if size_status != 0 {
        // The size is unknown, so nothing may be allocated: a read never
        // fails synchronously, the failure goes through the completion.
        return unsafe { crate::aio_completion::fail_completion(completion, size_status) };
    }
    let request = clipped_read_length(offset, len, image_size);
    if len != 0 && request == 0 {
        // Off past the image end: -EINVAL through the completion, the
        // caller's list is untouched (spec 3.1).
        return unsafe { crate::aio_completion::fail_completion(completion, -libc::EINVAL) };
    }
    let bl_addr = bl as usize;
    if request <= u32::MAX as usize {
        // One u32-sized bufferptr carries the whole read: the C core writes
        // into its storage directly (zero-copy).
        let fresh = unsafe { fns.fresh_ptr(request as u32) };
        let data = unsafe { fns.data(&fresh) };
        let mut retained = Retained::new(*fns);
        retained.push(fresh);
        let finisher: Box<dyn FnOnce(&mut isize) + Send> = Box::new(move |result| {
            let read = *result;
            if read < 0 {
                // The caller's list is untouched; `retained` releases the
                // fresh bufferptr when it drops.
                return;
            }
            let mut fresh = retained.into_ptrs().pop().unwrap_or_default();
            unsafe {
                bufferlist::replace_with_slice(fns, bl_addr as *mut Blist, &mut fresh, read as u32)
            };
        });
        unsafe {
            submit_with_finisher(completion, finisher, || {
                rbd_aio_read2(
                    ctx,
                    offset,
                    request,
                    data.cast::<c_char>(),
                    completion,
                    op_flags,
                )
            })
        }
    } else {
        // Beyond one u32-sized bufferptr: read contiguously, then build the
        // output list in u32-sized segments (the same observable contents).
        let mut buffer = vec![0u8; request];
        let data = buffer.as_mut_ptr();
        let finisher: Box<dyn FnOnce(&mut isize) + Send> = Box::new(move |result| {
            let read = *result;
            if read < 0 {
                return;
            }
            buffer.truncate(read as usize);
            unsafe {
                bufferlist::replace_from_contiguous(
                    fns,
                    bl_addr as *mut Blist,
                    buffer.as_ptr(),
                    buffer.len(),
                )
            };
        });
        unsafe {
            submit_with_finisher(completion, finisher, || {
                rbd_aio_read2(
                    ctx,
                    offset,
                    request,
                    data.cast::<c_char>(),
                    completion,
                    op_flags,
                )
            })
        }
    }
}

/// Common body of `aio_writesame` (section 8 input pattern): the pattern is
/// the whole list; one segment passes through zero-copy (retained), several
/// are coalesced once (the pattern is small in practice).
unsafe fn aio_writesame_body(
    ctx: *mut c_void,
    offset: u64,
    len: usize,
    bl: *mut Blist,
    comp: *mut AioCompletion,
    op_flags: c_int,
) -> c_int {
    let fns = match bufferlist::fns_or_status() {
        Ok(fns) => fns,
        Err(status) => return status as c_int,
    };
    let pattern_len = unsafe { fns.length(bl) } as usize;
    if pattern_len == 0 || !len.is_multiple_of(pattern_len) {
        return -libc::EINVAL;
    }
    let (mut retained, segments) = unsafe { fns.retained_segments(bl, pattern_len) };
    let mut coalesced: Option<Vec<u8>> = None;
    let pattern_ptr = if segments.len() == 1 {
        segments[0].0.cast::<c_char>()
    } else {
        let mut buffer = vec![0u8; pattern_len];
        let mut cursor = 0usize;
        for (base, size) in &segments {
            unsafe {
                core::ptr::copy_nonoverlapping(*base, buffer.as_mut_ptr().add(cursor), *size)
            };
            cursor += *size;
        }
        // The pattern was copied: the caller's references are no longer needed.
        unsafe { retained.release() };
        let ptr = buffer.as_ptr().cast::<c_char>();
        coalesced = Some(buffer);
        ptr
    };
    let completion = unsafe { completion_handle(comp) };
    let finisher: Box<dyn FnOnce(&mut isize) + Send> = Box::new(move |_result| {
        drop(retained);
        drop(coalesced);
    });
    unsafe {
        submit_with_finisher(completion, finisher, || {
            rbd_aio_writesame(
                ctx,
                offset,
                len,
                pattern_ptr,
                pattern_len,
                completion,
                op_flags,
            )
        })
    }
}

/// Common body of `aio_compare_and_write` (section 8 input, retained): the
/// first `len` bytes of each list, zero-copy into the vectored AIO core. The
/// C core publishes the image-absolute mismatch offset through
/// `mismatch_off` at completion (doc/spec/rustyrbd/cxx-abi.md Note S7 CAW);
/// the finisher only releases the retained references. `mismatch_off` is
/// written only on a mismatch (-EILSEQ).
// Eight parameters mirror the pinned C++ signature (section 13).
#[expect(clippy::too_many_arguments)]
unsafe fn aio_compare_and_write_body(
    ctx: *mut c_void,
    offset: u64,
    len: usize,
    cmp_bl: *mut Blist,
    bl: *mut Blist,
    comp: *mut AioCompletion,
    mismatch_off: *mut u64,
    op_flags: c_int,
) -> c_int {
    let fns = match bufferlist::fns_or_status() {
        Ok(fns) => fns,
        Err(status) => return status as c_int,
    };
    let cmp_have = unsafe { fns.length(cmp_bl) } as usize;
    let rep_have = unsafe { fns.length(bl) } as usize;
    if cmp_have < len || rep_have < len {
        return -libc::EINVAL;
    }
    let (cmp_retained, cmp_segments) = unsafe { fns.retained_segments(cmp_bl, len) };
    let (rep_retained, rep_segments) = unsafe { fns.retained_segments(bl, len) };
    let cmp_iovecs = iovecs(&cmp_segments);
    let rep_iovecs = iovecs(&rep_segments);
    let completion = unsafe { completion_handle(comp) };
    // The C core writes the image-absolute mismatch offset through
    // `mismatch_off` at completion (before this finisher and the callback);
    // the finisher must not re-scale it (doc/spec/rustyrbd/cxx-abi.md Note
    // S7 CAW).
    let finisher: Box<dyn FnOnce(&mut isize) + Send> = Box::new(move |_result| {
        drop(cmp_retained);
        drop(rep_retained);
    });
    unsafe {
        submit_with_finisher(completion, finisher, || {
            rbd_aio_compare_and_writev(
                ctx,
                offset,
                cmp_iovecs.as_ptr(),
                cmp_iovecs.len() as c_int,
                rep_iovecs.as_ptr(),
                rep_iovecs.len() as c_int,
                completion,
                mismatch_off,
                op_flags,
            ) as c_int
        })
    }
}

/// `Image::aio_write(uint64_t, size_t, bufferlist&, AioCompletion*)`: B-in
/// retained until completion; a list shorter than `len` is -EINVAL.
///
/// # Safety
/// `this` is a live `Image`; `bl` is a live list (may be mutated or destroyed
/// after submit); `comp` is a live wrapper kept alive through the callback.
#[unsafe(export_name = "_ZN6librbd5Image9aio_writeEmmRN4ceph6buffer7v15_2_04listEPNS_3RBD13AioCompletionE")]
pub unsafe extern "C-unwind" fn image_aio_write(
    this: *mut Image,
    offset: u64,
    len: usize,
    bl: *mut Blist,
    comp: *mut AioCompletion,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || bl.is_null() || comp.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        aio_write_body(ctx, offset, len, bl, comp, 0)
    })
}

/// `Image::aio_write2(uint64_t, size_t, bufferlist&, AioCompletion*, int)`:
/// B-in retained, with `op_flags`.
///
/// # Safety
/// As `image_aio_write`; `op_flags` are the RADOS operation flags.
#[unsafe(export_name = "_ZN6librbd5Image10aio_write2EmmRN4ceph6buffer7v15_2_04listEPNS_3RBD13AioCompletionEi")]
pub unsafe extern "C-unwind" fn image_aio_write2(
    this: *mut Image,
    offset: u64,
    len: usize,
    bl: *mut Blist,
    comp: *mut AioCompletion,
    op_flags: c_int,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || bl.is_null() || comp.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        aio_write_body(ctx, offset, len, bl, comp, op_flags)
    })
}

/// `Image::aio_read(uint64_t, size_t, bufferlist&, AioCompletion*)`: B-out rep
/// filled in the finisher before the callback; err: untouched.
///
/// # Safety
/// As `image_aio_write`; the caller keeps `bl` untouched until the callback.
#[unsafe(export_name = "_ZN6librbd5Image8aio_readEmmRN4ceph6buffer7v15_2_04listEPNS_3RBD13AioCompletionE")]
pub unsafe extern "C-unwind" fn image_aio_read(
    this: *mut Image,
    offset: u64,
    len: usize,
    bl: *mut Blist,
    comp: *mut AioCompletion,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || bl.is_null() || comp.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        aio_read_body(ctx, offset, len, bl, comp, 0)
    })
}

/// `Image::aio_read2(uint64_t, size_t, bufferlist&, AioCompletion*, int)`:
/// B-out rep with `op_flags`; err: untouched.
///
/// # Safety
/// As `image_aio_read`; `op_flags` are the RADOS operation flags.
#[unsafe(export_name = "_ZN6librbd5Image9aio_read2EmmRN4ceph6buffer7v15_2_04listEPNS_3RBD13AioCompletionEi")]
pub unsafe extern "C-unwind" fn image_aio_read2(
    this: *mut Image,
    offset: u64,
    len: usize,
    bl: *mut Blist,
    comp: *mut AioCompletion,
    op_flags: c_int,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || bl.is_null() || comp.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        aio_read_body(ctx, offset, len, bl, comp, op_flags)
    })
}

/// `Image::aio_discard(uint64_t, uint64_t, AioCompletion*)`: W.
///
/// # Safety
/// `this` is a live `Image`; `comp` is a live wrapper kept alive through the
/// callback.
#[unsafe(export_name = "_ZN6librbd5Image11aio_discardEmmPNS_3RBD13AioCompletionE")]
pub unsafe extern "C-unwind" fn image_aio_discard(
    this: *mut Image,
    offset: u64,
    len: u64,
    comp: *mut AioCompletion,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || comp.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_aio_discard(ctx, offset, len, completion_handle(comp))
    })
}

/// `Image::aio_writesame(uint64_t, size_t, bufferlist&, AioCompletion*, int)`:
/// B-in pattern; an empty pattern or `len % bl.length() != 0` is -EINVAL.
///
/// # Safety
/// As `image_aio_write`.
#[unsafe(export_name = "_ZN6librbd5Image13aio_writesameEmmRN4ceph6buffer7v15_2_04listEPNS_3RBD13AioCompletionEi")]
pub unsafe extern "C-unwind" fn image_aio_writesame(
    this: *mut Image,
    offset: u64,
    len: usize,
    bl: *mut Blist,
    comp: *mut AioCompletion,
    op_flags: c_int,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || bl.is_null() || comp.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        aio_writesame_body(ctx, offset, len, bl, comp, op_flags)
    })
}

/// `Image::aio_write_zeroes(uint64_t, size_t, AioCompletion*, int, int)`: W.
///
/// # Safety
/// `this` is a live `Image`; `comp` is a live wrapper kept alive through the
/// callback; `zero_flags` and `op_flags` are the pinned flag words.
#[unsafe(export_name = "_ZN6librbd5Image16aio_write_zeroesEmmPNS_3RBD13AioCompletionEii")]
pub unsafe extern "C-unwind" fn image_aio_write_zeroes(
    this: *mut Image,
    offset: u64,
    len: usize,
    comp: *mut AioCompletion,
    zero_flags: c_int,
    op_flags: c_int,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || comp.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_aio_write_zeroes(
            ctx,
            offset,
            len,
            completion_handle(comp),
            zero_flags,
            op_flags,
        )
    })
}

/// `Image::aio_compare_and_write(uint64_t, size_t, bufferlist&, bufferlist&,
/// AioCompletion*, uint64_t*, int)`: B-in x2 retained; either list shorter
/// than `len` is -EINVAL; `mismatch_off` is set only on a mismatch (-EILSEQ).
///
/// # Safety
/// As `image_aio_write`; `mismatch_off` is null or writable for one `uint64_t`
/// until completion.
#[unsafe(export_name = "_ZN6librbd5Image21aio_compare_and_writeEmmRN4ceph6buffer7v15_2_04listES5_PNS_3RBD13AioCompletionEPmi")]
pub unsafe extern "C-unwind" fn image_aio_compare_and_write(
    this: *mut Image,
    offset: u64,
    len: usize,
    cmp_bl: *mut Blist,
    bl: *mut Blist,
    comp: *mut AioCompletion,
    mismatch_off: *mut u64,
    op_flags: c_int,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || cmp_bl.is_null() || bl.is_null() || comp.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        aio_compare_and_write_body(ctx, offset, len, cmp_bl, bl, comp, mismatch_off, op_flags)
    })
}

/// `Image::aio_flush(AioCompletion*)`: W.
///
/// # Safety
/// `this` is a live `Image`; `comp` is a live wrapper kept alive through the
/// callback.
#[unsafe(export_name = "_ZN6librbd5Image9aio_flushEPNS_3RBD13AioCompletionE")]
pub unsafe extern "C-unwind" fn image_aio_flush(
    this: *mut Image,
    comp: *mut AioCompletion,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || comp.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_aio_flush(ctx, completion_handle(comp))
    })
}

/// `Image::poll_io_events(AioCompletion**, int)`: returns the public handles
/// (the wrappers) of the completed operations.
///
/// # Safety
/// `this` is a live `Image`; `comps` is writable for `numcomp` slots when
/// `numcomp > 0`.
#[unsafe(export_name = "_ZN6librbd5Image14poll_io_eventsEPPNS_3RBD13AioCompletionEi")]
pub unsafe extern "C-unwind" fn image_poll_io_events(
    this: *mut Image,
    comps: *mut *mut AioCompletion,
    numcomp: c_int,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe {
        rbd_poll_io_events(ctx, comps.cast::<*mut c_void>(), numcomp)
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

    /// One live-looking `AioCompletion`: its `pc` is non-null, so the wrappers
    /// reach the bufferlist/argument checks before the core refuses them.
    fn live_completion() -> *mut AioCompletion {
        static STORAGE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0x5678);
        STORAGE.as_ptr().cast::<AioCompletion>()
    }

    /// Closed-image (ctx null) argument checks: every S7 method takes the
    /// implicit `this` first and answers -EINVAL before touching any other
    /// argument (spec section 12).
    #[test]
    fn s7_methods_take_this_first_and_check_the_handle() {
        let closed = core::ptr::null_mut::<Image>();
        let comp = live_completion();
        let mut bl_storage = [0u64; 4];
        let bl = bl_storage.as_mut_ptr().cast::<Blist>();
        let mut mismatch = 0u64;
        let mut comps = [core::ptr::null_mut::<AioCompletion>(); 1];
        unsafe {
            assert_eq!(image_aio_write(closed, 0, 0, bl, comp), -libc::EINVAL);
            assert_eq!(image_aio_write2(closed, 0, 0, bl, comp, 0), -libc::EINVAL);
            assert_eq!(image_aio_read(closed, 0, 0, bl, comp), -libc::EINVAL);
            assert_eq!(image_aio_read2(closed, 0, 0, bl, comp, 0), -libc::EINVAL);
            assert_eq!(image_aio_discard(closed, 0, 0, comp), -libc::EINVAL);
            assert_eq!(
                image_aio_writesame(closed, 0, 0, bl, comp, 0),
                -libc::EINVAL
            );
            assert_eq!(
                image_aio_write_zeroes(closed, 0, 0, comp, 0, 0),
                -libc::EINVAL
            );
            assert_eq!(
                image_aio_compare_and_write(closed, 0, 0, bl, bl, comp, &mut mismatch, 0),
                -libc::EINVAL
            );
            assert_eq!(image_aio_flush(closed, comp), -libc::EINVAL);
            assert_eq!(
                image_poll_io_events(closed, comps.as_mut_ptr(), 1),
                -libc::EINVAL
            );
            // A null `this` is refused the same way.
            let null_this = core::ptr::null_mut::<Image>();
            assert_eq!(image_aio_write(null_this, 0, 0, bl, comp), -libc::EINVAL);
            assert_eq!(image_aio_discard(null_this, 0, 0, comp), -libc::EINVAL);
            assert_eq!(image_aio_flush(null_this, comp), -libc::EINVAL);
        }
        // No export wrote through the 8-byte object: guard word intact.
        assert_eq!(unsafe { *bl_storage.as_ptr() }, 0);
    }

    /// Null bufferlists and null completions are refused before the core.
    #[test]
    fn s7_null_bufferlists_and_completions() {
        let this = live_image();
        let comp = live_completion();
        let mut mismatch = 0u64;
        unsafe {
            assert_eq!(
                image_aio_write(this, 0, 0, core::ptr::null_mut(), comp),
                -libc::EINVAL
            );
            assert_eq!(
                image_aio_read(this, 0, 0, core::ptr::null_mut(), comp),
                -libc::EINVAL
            );
            assert_eq!(
                image_aio_writesame(this, 0, 0, core::ptr::null_mut(), comp, 0),
                -libc::EINVAL
            );
            assert_eq!(
                image_aio_compare_and_write(
                    this,
                    0,
                    0,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    comp,
                    &mut mismatch,
                    0
                ),
                -libc::EINVAL
            );
            // Null completions.
            let mut bl_storage = [0u64; 4];
            let bl = bl_storage.as_mut_ptr().cast::<Blist>();
            assert_eq!(
                image_aio_write(this, 0, 0, bl, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_aio_read(this, 0, 0, bl, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_aio_discard(this, 0, 0, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_aio_write_zeroes(this, 0, 0, core::ptr::null_mut(), 0, 0),
                -libc::EINVAL
            );
            assert_eq!(image_aio_flush(this, core::ptr::null_mut()), -libc::EINVAL);
        }
        assert_eq!(mismatch, 0);
    }

    /// A live handle without the librados buffer exports answers -ENOSYS for
    /// the bufferlist methods (spec section 3).
    #[test]
    fn s7_bufferlist_methods_need_the_loaded_librados() {
        let this = live_image();
        let comp = live_completion();
        let mut bl_storage = [0u64; 4];
        let bl = bl_storage.as_mut_ptr().cast::<Blist>();
        let mut mismatch = 0xA5A5u64;
        unsafe {
            assert_eq!(image_aio_write(this, 0, 4096, bl, comp), -libc::ENOSYS);
            assert_eq!(image_aio_read(this, 0, 4096, bl, comp), -libc::ENOSYS);
            assert_eq!(
                image_aio_writesame(this, 0, 4096, bl, comp, 0),
                -libc::ENOSYS
            );
            assert_eq!(
                image_aio_compare_and_write(this, 0, 4096, bl, bl, comp, &mut mismatch, 0),
                -libc::ENOSYS
            );
        }
        assert_eq!(mismatch, 0xA5A5, "the mismatch out is untouched on -ENOSYS");
        assert_eq!(
            unsafe { *bl_storage.as_ptr() },
            0,
            "the list is untouched on -ENOSYS"
        );
    }

    /// A read is clipped to the image end before anything is allocated: the
    /// storage is the clipped length, and a request at or past the end
    /// allocates nothing (the entry point then completes -EINVAL, spec 3.1).
    #[test]
    fn aio_read_allocates_only_the_clipped_length() {
        assert_eq!(clipped_read_length(0, 4096, 4096), 4096);
        assert_eq!(clipped_read_length(0, 4096, 64 << 20), 4096);
        // A huge `len` on a small image allocates the image remainder only.
        assert_eq!(clipped_read_length(0, 1 << 30, 4096), 4096);
        assert_eq!(clipped_read_length(4092, 1 << 30, 4096), 4);
        // At or past the end nothing is allocated; `len == 0` stays valid.
        assert_eq!(clipped_read_length(4096, 4096, 4096), 0);
        assert_eq!(clipped_read_length(8192, 4096, 4096), 0);
        assert_eq!(clipped_read_length(4096, 0, 4096), 0);
        assert_eq!(clipped_read_length(0, 0, 0), 0);
        assert_eq!(clipped_read_length(0, 1, 0), 0);
    }
}
