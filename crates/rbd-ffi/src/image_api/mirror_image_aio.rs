// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned C AIO mirror-image entry points.
//!
//! The `rbd_aio_mirror_image_*` entry points are the asynchronous forms of
//! the mirror-image promote/demote/create-snapshot writes and the
//! get-info/get-mode/get-status reads. Each claims the caller's completion,
//! binds its callback to the image's callback strand, pins the image until the
//! callback returns, and runs the corresponding synchronous entry point on a
//! worker thread, delivering its result through the completion. The read
//! forms are under `experimental-aio`; the write forms additionally require
//! `experimental-write`.

use super::ImageHandle;
use crate::{aio_completion::Ticket, image_api::CallbackPin};
use std::mem::size_of;
use std::os::raw::{c_int, c_void};
use std::sync::Arc;
use std::thread;

/// One C pointer owned by a single in-flight submission.
///
/// # Safety
/// Each transfer is exclusive: no caller or worker touches the pointer
/// concurrently, and the callback pin keeps the image alive until the
/// callback returns.
struct OpSlot(*mut c_void);
unsafe impl Send for OpSlot {}

impl OpSlot {
    fn ptr(&self) -> *mut c_void {
        self.0
    }
}

/// Claim the completion, bind its callback to the image strand, pin the image,
/// and run `op` on a worker thread, delivering its result through the
/// completion. Returns the submission status (`0` on acceptance).
fn submit(image: *mut c_void, handle: *mut c_void, op: Box<dyn FnOnce() -> c_int + Send>) -> c_int {
    let ticket = match unsafe { Ticket::claim(handle) } {
        Ok(ticket) => ticket,
        Err(error) => return error,
    };
    if image.is_null() {
        return ticket.fail(-libc::EINVAL, None);
    }
    let image_handle = unsafe { &*image.cast::<ImageHandle>() };
    if let Err(status) = ticket.bind_image_strand(image, &image_handle.strand) {
        return ticket.fail(status, None);
    }
    ticket.bind_image_events(image_handle);
    let pin = match CallbackPin::reserve(&image_handle.activity) {
        Ok(pin) => pin,
        Err(status) => return ticket.fail(status, None),
    };
    let retained = Arc::clone(&ticket.completion);
    let worker = thread::Builder::new()
        .name("rustyrbd-aio-mirror".into())
        .spawn({
            let worker_pin = pin.clone();
            move || {
                let status = op();
                retained.finish(status as isize, Some(worker_pin));
            }
        });
    if worker.is_err() {
        return ticket.fail(-libc::EAGAIN, Some(pin));
    }
    ticket.commit();
    0
}

/// Asynchronously promote an opened mirrored image to primary.
///
/// # Safety
/// `image` is a live, writable image handle; `handle` is a live, unsubmitted
/// completion; the caller retains its release obligation.
#[cfg(feature = "experimental-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_mirror_image_promote(
    image: *mut c_void,
    force: bool,
    handle: *mut c_void,
) -> c_int {
    let image = OpSlot(image);
    let image_ptr = image.0;
    let op = move || unsafe {
        super::mirror_image_promote::rbd_mirror_image_promote(image.ptr(), force)
    };
    submit(image_ptr, handle, Box::new(op))
}

/// Asynchronously demote an opened primary mirrored image.
///
/// # Safety
/// `image` is a live, writable image handle; `handle` is a live, unsubmitted
/// completion; the caller retains its release obligation.
#[cfg(feature = "experimental-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_mirror_image_demote(
    image: *mut c_void,
    handle: *mut c_void,
) -> c_int {
    let image = OpSlot(image);
    let image_ptr = image.0;
    let op = move || unsafe { super::mirror_image_promote::rbd_mirror_image_demote(image.ptr()) };
    submit(image_ptr, handle, Box::new(op))
}

/// Asynchronously create a mirror snapshot of an opened mirrored image.
///
/// # Safety
/// `image` is a live, writable image handle; `snap_id` remains valid for the
/// store on success; `handle` is a live, unsubmitted completion; the caller
/// retains its release obligation.
#[cfg(feature = "experimental-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_mirror_image_create_snapshot(
    image: *mut c_void,
    flags: u32,
    snap_id: *mut u64,
    handle: *mut c_void,
) -> c_int {
    if snap_id.is_null() {
        let ticket = match unsafe { Ticket::claim(handle) } {
            Ok(ticket) => ticket,
            Err(error) => return error,
        };
        return ticket.fail(-libc::EINVAL, None);
    }
    let image = OpSlot(image);
    let snap_id = OpSlot(snap_id as *mut c_void);
    let image_ptr = image.0;
    let op = move || unsafe {
        super::mirror_image_create_snapshot::rbd_mirror_image_create_snapshot2(
            image.ptr(),
            flags,
            snap_id.ptr() as *mut u64,
        )
    };
    submit(image_ptr, handle, Box::new(op))
}

/// Asynchronously get the mirror info of an opened image.
///
/// A caller-declared `info_size` other than the exported struct's is refused
/// synchronously with `-ERANGE`; the completion stays untouched (spec
/// section 5).
///
/// # Safety
/// `image` is a live image handle; `info` is writable for `info_size` bytes;
/// `handle` is a live, unsubmitted completion; the caller retains its release
/// obligation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_mirror_image_get_info(
    image: *mut c_void,
    info: *mut super::mirror_status::RbdMirrorImageInfo,
    info_size: usize,
    handle: *mut c_void,
) -> c_int {
    if info_size != size_of::<super::mirror_status::RbdMirrorImageInfo>() {
        return -libc::ERANGE;
    }
    let image = OpSlot(image);
    let info = OpSlot(info as *mut c_void);
    let image_ptr = image.0;
    let op = move || unsafe {
        super::mirror_image_info::rbd_mirror_image_get_info(
            image.ptr(),
            info.ptr() as *mut super::mirror_status::RbdMirrorImageInfo,
            info_size,
        )
    };
    submit(image_ptr, handle, Box::new(op))
}

/// Asynchronously get the mirror mode of an opened image.
///
/// # Safety
/// `image` is a live image handle; `mode` is writable; `handle` is a live,
/// unsubmitted completion; the caller retains its release obligation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_mirror_image_get_mode(
    image: *mut c_void,
    mode: *mut i32,
    handle: *mut c_void,
) -> c_int {
    if mode.is_null() {
        let ticket = match unsafe { Ticket::claim(handle) } {
            Ok(ticket) => ticket,
            Err(error) => return error,
        };
        return ticket.fail(-libc::EINVAL, None);
    }
    let image = OpSlot(image);
    let mode = OpSlot(mode as *mut c_void);
    let image_ptr = image.0;
    let op = move || unsafe {
        super::mirror_image::rbd_mirror_image_get_mode(image.ptr(), mode.ptr() as *mut i32)
    };
    submit(image_ptr, handle, Box::new(op))
}

/// Asynchronously get the global status of an opened image.
///
/// A caller-declared `status_size` other than the exported struct's is
/// refused synchronously with `-ERANGE`; the completion stays untouched
/// (spec section 5).
///
/// # Safety
/// `image` is a live image handle; `status` is writable for `status_size`
/// bytes; `handle` is a live, unsubmitted completion; the caller retains its
/// release obligation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_mirror_image_get_global_status(
    image: *mut c_void,
    status: *mut super::mirror_status::RbdMirrorImageGlobalStatus,
    status_size: usize,
    handle: *mut c_void,
) -> c_int {
    if status_size != size_of::<super::mirror_status::RbdMirrorImageGlobalStatus>() {
        return -libc::ERANGE;
    }
    let image = OpSlot(image);
    let status = OpSlot(status as *mut c_void);
    let image_ptr = image.0;
    let op = move || unsafe {
        super::mirror_status::rbd_mirror_image_get_global_status(
            image.ptr(),
            status.ptr() as *mut super::mirror_status::RbdMirrorImageGlobalStatus,
            status_size,
        )
    };
    submit(image_ptr, handle, Box::new(op))
}

/// Asynchronously get the (deprecated) status of an opened image.
///
/// A caller-declared `status_size` other than the exported struct's is
/// refused synchronously with `-ERANGE`; the completion stays untouched
/// (spec section 5).
///
/// # Safety
/// `image` is a live image handle; `status` is writable for `status_size`
/// bytes; `handle` is a live, unsubmitted completion; the caller retains its
/// release obligation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_mirror_image_get_status(
    image: *mut c_void,
    status: *mut super::mirror_image_status::RbdMirrorImageStatus,
    status_size: usize,
    handle: *mut c_void,
) -> c_int {
    if status_size != size_of::<super::mirror_image_status::RbdMirrorImageStatus>() {
        return -libc::ERANGE;
    }
    let image = OpSlot(image);
    let status = OpSlot(status as *mut c_void);
    let image_ptr = image.0;
    let op = move || unsafe {
        super::mirror_image_status::rbd_mirror_image_get_status(
            image.ptr(),
            status.ptr() as *mut super::mirror_image_status::RbdMirrorImageStatus,
            status_size,
        )
    };
    submit(image_ptr, handle, Box::new(op))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aio_completion::{
        rbd_aio_create_completion, rbd_aio_get_return_value, rbd_aio_release,
        rbd_aio_wait_for_complete,
    };
    use std::ptr;

    #[test]
    fn submit_rejects_a_null_completion() {
        let image = std::ptr::NonNull::dangling().as_ptr();
        let status = submit(image, ptr::null_mut(), Box::new(|| 0));
        assert_eq!(status, -libc::EINVAL);
    }

    #[test]
    fn submit_fails_a_null_image_through_the_completion() {
        let mut handle = ptr::null_mut();
        assert_eq!(
            unsafe { rbd_aio_create_completion(ptr::null_mut(), None, &mut handle) },
            0
        );
        let status = submit(ptr::null_mut(), handle, Box::new(|| 0));
        assert_eq!(status, 0);
        assert_eq!(unsafe { rbd_aio_wait_for_complete(handle) }, 0);
        assert_eq!(
            unsafe { rbd_aio_get_return_value(handle) },
            -libc::EINVAL as isize
        );
        unsafe { rbd_aio_release(handle) };
    }

    /// A caller-declared struct size that differs from the exported struct is
    /// a synchronous -ERANGE: the completion is never claimed and cannot
    /// complete (spec section 5).
    #[test]
    fn size_mismatches_are_synchronous_erange() {
        let image = std::ptr::NonNull::<u8>::dangling()
            .as_ptr()
            .cast::<c_void>();
        let mut handle = ptr::null_mut();
        assert_eq!(
            unsafe { rbd_aio_create_completion(ptr::null_mut(), None, &mut handle) },
            0
        );
        assert_eq!(
            unsafe { rbd_aio_mirror_image_get_info(image, ptr::null_mut(), 0, handle) },
            -libc::ERANGE
        );
        assert_eq!(
            unsafe { rbd_aio_mirror_image_get_global_status(image, ptr::null_mut(), 0, handle) },
            -libc::ERANGE
        );
        assert_eq!(
            unsafe { rbd_aio_mirror_image_get_status(image, ptr::null_mut(), 0, handle) },
            -libc::ERANGE
        );
        // The completion stays untouched: nothing was submitted for it.
        assert_eq!(
            unsafe { crate::aio_completion::rbd_aio_is_complete(handle) },
            0
        );
        assert_eq!(unsafe { rbd_aio_get_return_value(handle) }, 0);
        unsafe { rbd_aio_release(handle) };
    }

    /// Only the exact exported struct size is accepted: a larger declaration
    /// is refused like a smaller one (spec section 5).
    #[test]
    fn only_the_exact_struct_size_is_accepted() {
        let image = std::ptr::NonNull::<u8>::dangling()
            .as_ptr()
            .cast::<c_void>();
        let mut handle = ptr::null_mut();
        assert_eq!(
            unsafe { rbd_aio_create_completion(ptr::null_mut(), None, &mut handle) },
            0
        );
        let info_size = size_of::<super::super::mirror_status::RbdMirrorImageInfo>();
        let status_size = size_of::<super::super::mirror_image_status::RbdMirrorImageStatus>();
        assert_eq!(
            unsafe { rbd_aio_mirror_image_get_info(image, ptr::null_mut(), info_size + 1, handle) },
            -libc::ERANGE
        );
        assert_eq!(
            unsafe {
                rbd_aio_mirror_image_get_status(image, ptr::null_mut(), status_size - 1, handle)
            },
            -libc::ERANGE
        );
        assert_eq!(
            unsafe { crate::aio_completion::rbd_aio_is_complete(handle) },
            0
        );
        unsafe { rbd_aio_release(handle) };
    }
}
