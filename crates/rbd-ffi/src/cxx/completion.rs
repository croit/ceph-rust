// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! `librbd::RBD::AioCompletion` exports (spec section 7, step S3).
//!
//! The 8-byte wrapper holds one word, `pc`: the shared `Completion` (whose
//! first word points at itself for a C handle and whose `public` handle is
//! the wrapper). Every method reads `pc`, resolves the completion through
//! the C entry points, and answers the section 12 values for a null `pc`.
//! `release()` goes through `rbd_aio_release`, which drops the completion
//! reference and frees the wrapper with the global sized `operator delete`.
use super::layout::AioCompletion;
use super::{first_word, guarded};
use crate::aio_completion::{
    rbd_aio_get_arg, rbd_aio_get_return_value, rbd_aio_is_complete, rbd_aio_release,
    rbd_aio_wait_for_complete,
};
use core::ffi::{c_int, c_void};
use gnucxx::export_pair;

type CompleteCb = unsafe extern "C" fn(*mut c_void, *mut c_void);

// `AioCompletion::AioCompletion(void *cb_arg, callback_t)` C1/C2.
//
// A failed dispatch initialization stores `pc = null`; later calls on the
// wrapper return the section 12 values. Out of memory aborts, as every
// allocation in this library does (spec section 7).
//
// Safety: `this` is caller-provided storage valid for one `AioCompletion`.
export_pair! {
    "_ZN6librbd3RBD13AioCompletionC1EPvPFvS2_S2_E" => aio_completion_ctor_1,
    "_ZN6librbd3RBD13AioCompletionC2EPvPFvS2_S2_E" => aio_completion_ctor_2;
    unsafe extern "C-unwind" fn aio_completion_ctor(
        this: *mut AioCompletion,
        cb_arg: *mut c_void,
        complete_cb: Option<CompleteCb>,
    ) {
        if this.is_null() {
            return;
        }
        let completion = guarded(None, || {
            if crate::aio_dispatch::initialize().is_err() {
                return None;
            }
            Some(crate::aio_completion::allocate_completion(
                cb_arg as usize,
                complete_cb,
                this.cast::<c_void>(),
            ))
        });
        match completion {
            Some(completion) => {
                unsafe { (*this).pc = std::sync::Arc::as_ptr(&completion).cast_mut().cast() };
                let _ = std::sync::Arc::into_raw(completion);
            }
            None => unsafe { (*this).pc = core::ptr::null_mut() },
        }
    }
}

/// `AioCompletion::is_complete()`: false for a null `pc`.
///
/// # Safety
/// `this` is a live wrapper.
#[unsafe(export_name = "_ZN6librbd3RBD13AioCompletion11is_completeEv")]
pub unsafe extern "C-unwind" fn aio_completion_is_complete(this: *mut AioCompletion) -> bool {
    guarded(false, || unsafe {
        rbd_aio_is_complete(first_word(this.cast::<c_void>())) != 0
    })
}

/// `AioCompletion::wait_for_complete()`: -EINVAL for a null `pc`.
///
/// # Safety
/// `this` is a live wrapper; the callback must not wait on its own
/// completion.
#[unsafe(export_name = "_ZN6librbd3RBD13AioCompletion17wait_for_completeEv")]
pub unsafe extern "C-unwind" fn aio_completion_wait_for_complete(
    this: *mut AioCompletion,
) -> c_int {
    guarded(-libc::EINVAL, || unsafe {
        rbd_aio_wait_for_complete(first_word(this.cast::<c_void>()))
    })
}

/// `AioCompletion::get_return_value()`: -EINVAL for a null `pc`.
///
/// # Safety
/// `this` is a live wrapper.
#[unsafe(export_name = "_ZN6librbd3RBD13AioCompletion16get_return_valueEv")]
pub unsafe extern "C-unwind" fn aio_completion_get_return_value(this: *mut AioCompletion) -> isize {
    guarded(-libc::EINVAL as isize, || unsafe {
        rbd_aio_get_return_value(first_word(this.cast::<c_void>()))
    })
}

/// `AioCompletion::get_arg()`: null for a null `pc`.
///
/// # Safety
/// `this` is a live wrapper.
#[unsafe(export_name = "_ZN6librbd3RBD13AioCompletion7get_argEv")]
pub unsafe extern "C-unwind" fn aio_completion_get_arg(this: *mut AioCompletion) -> *mut c_void {
    guarded(core::ptr::null_mut(), || unsafe {
        rbd_aio_get_arg(first_word(this.cast::<c_void>()))
    })
}

/// `AioCompletion::release()`: drops the completion reference and frees the
/// wrapper (`operator delete(this, 8)`); a null `pc` frees the wrapper only.
///
/// # Safety
/// `this` is a live wrapper and this release obligation is outstanding.
#[unsafe(export_name = "_ZN6librbd3RBD13AioCompletion7releaseEv")]
pub unsafe extern "C-unwind" fn aio_completion_release(this: *mut AioCompletion) {
    if this.is_null() {
        return;
    }
    if unsafe { (*this).pc }.is_null() {
        // 8 = sizeof(librbd::RBD::AioCompletion); layout.rs asserts it.
        unsafe { gnucxx::gnu_delete(this.cast::<c_void>(), 8) };
        return;
    }
    // Pass the wrapper itself: `rbd_aio_release` resolves its first word
    // (`pc`) and frees the wrapper because it differs from the completion.
    guarded((), || unsafe { rbd_aio_release(this.cast::<c_void>()) });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The implicit `this` of a non-static member is first and never written
    /// through: guard bytes after the 8-byte wrapper catch it.
    #[test]
    fn member_exports_take_this_first_and_leave_it_untouched() {
        // u64 storage: the wrapper holds a pointer and needs 8-byte alignment.
        let mut storage = [0x5a5a_5a5a_5a5a_5a5a_u64; 2];
        let this = storage.as_mut_ptr().cast::<AioCompletion>();
        unsafe { (*this).pc = core::ptr::null_mut() };
        assert!(!unsafe { aio_completion_is_complete(this) });
        assert_eq!(
            unsafe { aio_completion_get_return_value(this) },
            -libc::EINVAL as isize
        );
        assert_eq!(
            unsafe { aio_completion_get_arg(this) },
            core::ptr::null_mut()
        );
        assert_eq!(
            unsafe { aio_completion_wait_for_complete(this) },
            -libc::EINVAL
        );
        // release() frees the wrapper with operator delete, so it is not
        // called on stack storage; s3-completion.cc covers it.
        assert_eq!(storage[1], 0x5a5a_5a5a_5a5a_5a5a);
    }

    /// The constructor stores `pc` and wires the public handle: callbacks and
    /// `rbd_aio_get_arg` see the wrapper and its argument.
    #[test]
    fn the_ctor_stores_pc_and_the_callback_sees_the_wrapper() {
        struct Seen {
            handle: core::sync::atomic::AtomicUsize,
        }
        unsafe extern "C" fn see(handle: *mut c_void, arg: *mut c_void) {
            let seen = unsafe { &*arg.cast::<Seen>() };
            seen.handle
                .store(handle as usize, core::sync::atomic::Ordering::Release);
        }
        let seen = Box::leak(Box::new(Seen {
            handle: core::sync::atomic::AtomicUsize::new(usize::MAX),
        }));
        let mut storage = [0u64; 1];
        let this = storage.as_mut_ptr().cast::<AioCompletion>();
        unsafe {
            aio_completion_ctor(
                this,
                core::ptr::from_ref(seen).cast::<c_void>().cast_mut(),
                Some(see),
            )
        };
        let pc = unsafe { (*this).pc };
        assert!(!pc.is_null());
        // Not owned: the ctor's reference is released by rbd_aio_release below.
        let completion = core::mem::ManuallyDrop::new(unsafe {
            std::sync::Arc::from_raw(pc.cast::<crate::aio_completion::Completion>())
        });
        completion.finish(3, None);
        assert_eq!(
            seen.handle.load(core::sync::atomic::Ordering::Acquire),
            this as usize
        );
        assert_eq!(
            unsafe { rbd_aio_get_arg(pc) },
            core::ptr::from_ref(seen).cast::<c_void>().cast_mut()
        );
        assert_eq!(unsafe { rbd_aio_get_return_value(pc) }, 3);
        unsafe { rbd_aio_release(pc) };
    }
}
