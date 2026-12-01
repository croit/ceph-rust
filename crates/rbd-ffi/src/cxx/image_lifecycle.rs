// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! `librbd::Image` lifecycle exports (spec section 13, step S3):
//! default/move constructors, destructors, move assignment, `close` and
//! `aio_close`.
//!
//! `Image` is one word, `ctx`: our `rbd_image_t`, null when closed. The
//! stock-crash cases (null `this`, null `ctx`) answer the section 12 values.
use super::layout::{AioCompletion, Image};
use super::{first_word, guarded};
use core::ffi::{c_int, c_void};
use gnucxx::export_pair;

// `Image::Image()` C1/C2: `ctx = null`.
//
// Safety: `this` is caller-provided storage valid for one `Image`.
export_pair! {
    "_ZN6librbd5ImageC1Ev" => image_ctor_1, "_ZN6librbd5ImageC2Ev" => image_ctor_2;
    unsafe extern "C-unwind" fn image_ctor(this: *mut Image) {
        if !this.is_null() {
            unsafe { (*this).ctx = core::ptr::null_mut() };
        }
    }
}

// `Image::Image(Image&&)` C1/C2: steal `rhs.ctx`, leave `rhs` closed.
//
// Safety: `this` and `rhs` are live, non-aliased `Image` objects.
export_pair! {
    "_ZN6librbd5ImageC1EOS0_" => image_move_ctor_1, "_ZN6librbd5ImageC2EOS0_" => image_move_ctor_2;
    unsafe extern "C-unwind" fn image_move_ctor(this: *mut Image, rhs: *mut Image) {
        if this.is_null() || rhs.is_null() {
            return;
        }
        let ctx = unsafe { (*rhs).ctx };
        unsafe {
            (*rhs).ctx = core::ptr::null_mut();
            (*this).ctx = ctx;
        }
    }
}

// `Image::~Image()` D1/D2: close if `ctx` is set, result ignored.
//
// Safety: `this` is a live `Image` being destroyed.
export_pair! {
    "_ZN6librbd5ImageD1Ev" => image_dtor_1, "_ZN6librbd5ImageD2Ev" => image_dtor_2;
    unsafe extern "C-unwind" fn image_dtor(this: *mut Image) {
        if this.is_null() {
            return;
        }
        let ctx = unsafe { (*this).ctx };
        unsafe { (*this).ctx = core::ptr::null_mut() };
        if !ctx.is_null() {
            let _ = guarded(-libc::EIO, || unsafe { crate::image_api::rbd_close(ctx) });
        }
    }
}

/// `Image::operator=(Image&&)`: swap through a temporary, so the old image is
/// closed at the end of the call and `rhs` is left closed (spec section 9).
/// Returns `*this`.
///
/// # Safety
/// `this` and `rhs` are live `Image` objects.
#[unsafe(export_name = "_ZN6librbd5ImageaSEOS0_")]
pub unsafe extern "C-unwind" fn image_move_assign(this: *mut Image, rhs: *mut Image) -> *mut Image {
    if this.is_null() || rhs.is_null() {
        return this;
    }
    let rhs_ctx = unsafe { (*rhs).ctx };
    let old_ctx = unsafe { (*this).ctx };
    unsafe {
        (*rhs).ctx = core::ptr::null_mut();
        (*this).ctx = rhs_ctx;
    }
    // Self-assignment: the temporary's `ctx` is the image we just installed.
    if !old_ctx.is_null() && old_ctx != rhs_ctx {
        let _ = guarded(-libc::EIO, || unsafe {
            crate::image_api::rbd_close(old_ctx)
        });
    }
    this
}

/// `Image::close()`: `ctx = null` first, then close; an empty image is 0.
///
/// # Safety
/// `this` is a live `Image`.
#[unsafe(export_name = "_ZN6librbd5Image5closeEv")]
pub unsafe extern "C-unwind" fn image_close(this: *mut Image) -> c_int {
    if this.is_null() {
        return -libc::EINVAL;
    }
    let ctx = unsafe { (*this).ctx };
    if ctx.is_null() {
        return 0;
    }
    unsafe { (*this).ctx = core::ptr::null_mut() };
    guarded(-libc::EIO, || unsafe { crate::image_api::rbd_close(ctx) })
}

/// `Image::aio_close(AioCompletion*)`: an empty image is -EINVAL. `ctx = null`
/// before the asynchronous close starts; a refused close (bad completion,
/// image busy) leaves the handle unconsumed, so `ctx` is restored and the
/// image stays open instead of leaking (spec section 7).
///
/// # Safety
/// `this` is a live `Image`; `completion` is null or a live wrapper, and the
/// caller keeps it alive through the callback.
#[unsafe(export_name = "_ZN6librbd5Image9aio_closeEPNS_3RBD13AioCompletionE")]
pub unsafe extern "C-unwind" fn image_aio_close(
    this: *mut Image,
    completion: *mut AioCompletion,
) -> c_int {
    if this.is_null() {
        return -libc::EINVAL;
    }
    let ctx = unsafe { (*this).ctx };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    unsafe { (*this).ctx = core::ptr::null_mut() };
    let rc = guarded(-libc::EIO, || unsafe {
        crate::aio_completion::rbd_aio_close(ctx, first_word(completion.cast::<c_void>()))
    });
    if rc < 0 {
        unsafe { (*this).ctx = ctx };
    }
    rc
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Non-static members take the implicit `this` first and never write
    /// through it: guard bytes after the 8-byte object catch it.
    #[test]
    fn members_take_this_first_and_leave_it_untouched() {
        // u64 storage: `Image` holds a pointer and needs 8-byte alignment.
        let mut storage = [0x5a5a_5a5a_5a5a_5a5a_u64; 2];
        let this = storage.as_mut_ptr().cast::<Image>();
        unsafe { image_ctor_1(this) };
        assert!(unsafe { (*this).ctx }.is_null());
        assert_eq!(unsafe { image_close(this) }, 0);
        assert_eq!(unsafe { image_close(core::ptr::null_mut()) }, -libc::EINVAL);
        assert_eq!(
            unsafe { image_aio_close(this, core::ptr::null_mut()) },
            -libc::EINVAL
        );
        assert_eq!(storage[1], 0x5a5a_5a5a_5a5a_5a5a);
    }

    /// Move steals, move-assign swaps through a temporary, and the
    /// destructor closes what it holds. With empty images every path is a
    /// no-op; the live-handle order is asserted by `s3-lifecycle.cc`.
    #[test]
    fn move_semantics_follow_the_stock_order() {
        let mut a = [0u64; 1];
        let a = a.as_mut_ptr().cast::<Image>();
        let mut b = [0u64; 1];
        let b = b.as_mut_ptr().cast::<Image>();
        let mut c = [0u64; 1];
        let c = c.as_mut_ptr().cast::<Image>();
        unsafe {
            image_ctor_1(a);
            image_ctor_1(b);
            image_ctor_1(c);
            assert!((*a).ctx.is_null());
            assert!((*b).ctx.is_null());
            // A dtor of an empty image is a no-op.
            image_dtor_1(a);
            // Move ctor steals from `rhs`; an empty source stays empty.
            image_move_ctor_1(c, b);
            assert!((*b).ctx.is_null());
            assert!((*c).ctx.is_null());
            // Move assign returns `*this` and leaves `rhs` closed.
            assert_eq!(image_move_assign(c, b), c);
            assert!((*c).ctx.is_null());
            assert!((*b).ctx.is_null());
            // A null `rhs` is refused without touching `this`.
            assert_eq!(image_move_assign(c, core::ptr::null_mut()), c);
            assert!((*c).ctx.is_null());
            image_dtor_1(b);
            image_dtor_1(c);
        }
    }
}
