// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned C quiesce / poll / notification entry points on an open image handle.
//!
//! Image AIO completions retain queue references until poll or close. The fd
//! remains caller-owned. Quiesce callback dispatch is a separate subsystem.

use super::ImageHandle;
use std::{
    ffi::{c_int, c_void},
    sync::Mutex,
};

/// Pinned `EVENT_TYPE_PIPE` / `EVENT_TYPE_EVENTFD` socket kinds.
const EVENT_TYPE_PIPE: c_int = 1;
const EVENT_TYPE_EVENTFD: c_int = 2;

#[derive(Default)]
struct EventState {
    socket: Option<(c_int, c_int)>,
    #[cfg(feature = "experimental-aio")]
    completed: std::collections::VecDeque<std::sync::Arc<crate::aio_completion::Completion>>,
}

/// Shared independently of the image lifetime by accepted operations.
#[derive(Default)]
pub(crate) struct ImageEvents {
    state: Mutex<EventState>,
}

impl std::fmt::Debug for ImageEvents {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImageEvents").finish_non_exhaustive()
    }
}

impl ImageEvents {
    pub(crate) fn register(&self, fd: c_int, kind: c_int) -> c_int {
        if fd < 0 || !matches!(kind, EVENT_TYPE_PIPE | EVENT_TYPE_EVENTFD) {
            return -libc::EINVAL;
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if state.socket.is_some() {
            return -libc::EINVAL;
        }
        state.socket = Some((fd, kind));
        0
    }

    #[cfg(feature = "experimental-aio")]
    pub(crate) fn complete(&self, completion: std::sync::Arc<crate::aio_completion::Completion>) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let Some((fd, kind)) = state.socket else {
            return;
        };
        state.completed.push_back(completion);
        let value = 1u64.to_ne_bytes();
        let bytes = if kind == EVENT_TYPE_EVENTFD {
            &value[..]
        } else {
            &value[..1]
        };
        loop {
            let written = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
            if written == bytes.len() as isize {
                break;
            }
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            // A full nonblocking fd is already readable. The queue retains all
            // completions; one readiness notification is sufficient to drain it.
            if error.raw_os_error() != Some(libc::EAGAIN) {
                rustyrados::diag!("WARNING RBD completion notification failed: {error}");
            }
            break;
        }
    }

    #[cfg(feature = "experimental-aio")]
    pub(crate) fn poll(&self, comps: &mut [*mut c_void]) -> c_int {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let mut count = 0;
        for output in comps {
            let Some(completion) = state.completed.pop_front() else {
                break;
            };
            *output = completion.public_handle();
            // Poll returns the original caller-owned completion; the queue
            // reference ends here and adds no extra release obligation.
            count += 1;
        }
        count
    }
}

/// Register an event-socket file descriptor on the image handle.
///
/// # Safety
/// `image` is a live image handle; `fd` is a valid file descriptor of the
/// given `type`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_set_image_notification(
    image: *mut c_void,
    fd: c_int,
    type_: c_int,
) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    if type_ != EVENT_TYPE_PIPE && type_ != EVENT_TYPE_EVENTFD {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    handle.event_socket.register(fd, type_)
}

/// Retrieve completed asynchronous I/O operations signalled through the event
/// socket.
///
/// # Safety
/// `image` is a live image handle and `comps` is writable for `numcomp`
/// `rbd_completion_t` slots when `numcomp > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_poll_io_events(
    image: *mut c_void,
    comps: *mut *mut c_void,
    numcomp: c_int,
) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    if numcomp <= 0 || comps.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    #[cfg(feature = "experimental-aio")]
    return handle
        .event_socket
        .poll(unsafe { std::slice::from_raw_parts_mut(comps, numcomp as usize) });
    #[cfg(not(feature = "experimental-aio"))]
    0
}

/// Register a quiesce/unquiesce watcher on the image handle.
///
/// # Safety
/// `image` is a live image handle, `handle` is writable, and `quiesce_cb`,
/// `unquiesce_cb`, and `arg` stay valid until `rbd_quiesce_unwatch`. Null
/// callbacks are safe empty subscriptions. Quiesce requires explicit
/// `rbd_quiesce_complete` unless its callback is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_quiesce_watch(
    image: *mut c_void,
    quiesce_cb: Option<unsafe extern "C" fn(*mut c_void)>,
    unquiesce_cb: Option<unsafe extern "C" fn(*mut c_void)>,
    arg: *mut c_void,
    handle: *mut u64,
) -> c_int {
    if image.is_null() || handle.is_null() {
        return -libc::EINVAL;
    }
    let handle_ref = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle_ref.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    // Bind completion lookup before making the first callback visible.
    handle_ref.quiesce_watchers.bind_image(image as usize);
    match handle_ref
        .quiesce_watchers
        .register(quiesce_cb, unquiesce_cb, arg, |assigned| unsafe {
            handle.write(assigned)
        }) {
        Ok(_) => 0,
        Err(status) => status,
    }
}

/// Report that a registered watcher has finished quiescing.
///
/// # Safety
/// `image` is a live image handle and `handle` is a handle returned by
/// `rbd_quiesce_watch`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_quiesce_complete(image: *mut c_void, handle: u64, result: c_int) {
    if image.is_null() {
        return;
    }
    // An admitted callback may finish while close is waiting for its cycle.
    // The stable registry remains on the image through close; new activity
    // admission would incorrectly reject the completion and strand that wait.
    crate::rados_context::QuiesceWatchers::complete_image(image as usize, handle, result);
}

/// Unregister a quiesce/unquiesce watcher.
///
/// # Safety
/// `image` is a live image handle and `handle` is a handle returned by
/// `rbd_quiesce_watch`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_quiesce_unwatch(image: *mut c_void, handle: u64) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let handle_ref = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle_ref.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    handle_ref.quiesce_watchers.unregister(handle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr;

    extern "C" fn dummy(_arg: *mut c_void) {}

    #[test]
    fn set_image_notification_rejects_missing_or_bad_arguments() {
        assert_eq!(
            unsafe { rbd_set_image_notification(ptr::null_mut(), 3, EVENT_TYPE_PIPE) },
            -libc::EINVAL
        );
        // An invalid type is rejected before any handle access.
        assert_eq!(
            unsafe { rbd_set_image_notification(ptr::dangling_mut(), 3, 7) },
            -libc::EINVAL
        );
    }

    #[test]
    fn poll_io_events_rejects_missing_or_empty_arguments() {
        assert_eq!(
            unsafe { rbd_poll_io_events(ptr::null_mut(), ptr::null_mut(), 1) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_poll_io_events(ptr::dangling_mut(), ptr::null_mut(), 0) },
            -libc::EINVAL
        );
    }

    #[test]
    fn quiesce_watch_rejects_missing_arguments() {
        assert_eq!(
            unsafe {
                rbd_quiesce_watch(
                    ptr::null_mut(),
                    Some(dummy),
                    Some(dummy),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_quiesce_watch(
                    ptr::dangling_mut(),
                    Some(dummy),
                    Some(dummy),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            },
            -libc::EINVAL
        );
    }

    #[test]
    fn quiesce_unwatch_rejects_a_missing_image() {
        assert_eq!(
            unsafe { rbd_quiesce_unwatch(ptr::null_mut(), 0) },
            -libc::EINVAL
        );
    }

    #[test]
    fn quiesce_complete_tolerates_a_null_image() {
        unsafe { rbd_quiesce_complete(ptr::null_mut(), 0, 0) };
    }
}
