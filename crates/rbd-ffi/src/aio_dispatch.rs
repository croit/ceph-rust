// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Deferred local AIO results. One worker serves submission failures and empty
//! reads; application callbacks never fall back onto the submitting thread.

use std::{
    cell::Cell,
    collections::VecDeque,
    sync::{
        Arc, Condvar, Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
};

type Job = Box<dyn FnOnce() + Send>;

struct Dispatch {
    queue: Mutex<VecDeque<Job>>,
    changed: Condvar,
    waiters: AtomicUsize,
}

static DISPATCH: OnceLock<Arc<Dispatch>> = OnceLock::new();
static INIT: Mutex<()> = Mutex::new(());
thread_local! {
    static CURRENT: Cell<bool> = const { Cell::new(false) };
}

/// Establish execution capacity before handing out a completion. Failure is a
/// creation error, so no accepted operation needs synchronous callback fallback.
pub(super) fn initialize() -> Result<(), i32> {
    if DISPATCH.get().is_some() {
        return Ok(());
    }
    let _init = INIT.lock().unwrap_or_else(|p| p.into_inner());
    if DISPATCH.get().is_some() {
        return Ok(());
    }
    let dispatch = Arc::new(Dispatch {
        queue: Mutex::new(VecDeque::new()),
        changed: Condvar::new(),
        waiters: AtomicUsize::new(0),
    });
    let worker = Arc::clone(&dispatch);
    thread::Builder::new()
        .name("rustyrbd-local-aio".into())
        .spawn(move || {
            CURRENT.set(true);
            worker.drain_until(|| false);
        })
        .map_err(|_| -libc::EAGAIN)?;
    let _ = DISPATCH.set(dispatch);
    Ok(())
}

pub(super) fn submit(job: impl FnOnce() + Send + 'static) {
    let dispatch = DISPATCH.get().expect("completion initializes dispatch");
    let mut queue = dispatch.queue.lock().unwrap_or_else(|p| p.into_inner());
    queue.push_back(Box::new(job));
    dispatch.changed.notify_one();
}

impl Dispatch {
    fn drain_until(&self, settled: impl Fn() -> bool) {
        let mut queue = self.queue.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            if settled() {
                return;
            }
            if let Some(job) = queue.pop_front() {
                drop(queue);
                job();
                queue = self.queue.lock().unwrap_or_else(|p| p.into_inner());
            } else {
                queue = self.changed.wait(queue).unwrap_or_else(|p| p.into_inner());
            }
        }
    }
}

/// A local-result callback may submit and wait for another local result. Drain
/// its queue cooperatively rather than blocking the worker needed by that result.
pub(super) fn wait_if_current(settled: impl Fn() -> bool) {
    if is_current() {
        let dispatch = DISPATCH.get().expect("running dispatcher");
        dispatch.waiters.fetch_add(1, Ordering::SeqCst);
        dispatch.drain_until(settled);
        dispatch.waiters.fetch_sub(1, Ordering::SeqCst);
    }
}

pub(super) fn is_current() -> bool {
    CURRENT.get()
}

/// A nested waiter may await an operation completed on a different executor.
/// Pair the predicate check with this lock to prevent a lost notification.
pub(super) fn completed() {
    if let Some(dispatch) = DISPATCH.get()
        && dispatch.waiters.load(Ordering::SeqCst) != 0
    {
        let _queue = dispatch.queue.lock().unwrap_or_else(|p| p.into_inner());
        dispatch.changed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use crate::{aio_completion::*, image_api::rbd_aio_read};
    use std::{collections::HashSet, ffi::c_void, sync::mpsc, thread, time::Duration};

    unsafe extern "C" fn observe(handle: *mut c_void, arg: *mut c_void) {
        let tx = unsafe { &*arg.cast::<mpsc::Sender<(thread::ThreadId, isize, i32)>>() };
        let _ = tx.send((
            thread::current().id(),
            unsafe { rbd_aio_get_return_value(handle) },
            unsafe { rbd_aio_is_complete(handle) },
        ));
    }

    #[test]
    fn rejected_aio_burst_reuses_one_off_caller_worker() {
        let (tx, rx) = mpsc::channel();
        let caller = thread::current().id();
        let mut completions = Vec::new();
        for _ in 0..128 {
            let mut completion = std::ptr::null_mut();
            assert_eq!(
                unsafe {
                    rbd_aio_create_completion(
                        (&tx as *const mpsc::Sender<(thread::ThreadId, isize, i32)>)
                            .cast_mut()
                            .cast(),
                        Some(observe),
                        &mut completion,
                    )
                },
                0
            );
            assert_eq!(
                unsafe {
                    rbd_aio_read(std::ptr::null_mut(), 0, 0, std::ptr::null_mut(), completion)
                },
                0
            );
            completions.push(completion);
        }
        let mut workers = HashSet::new();
        for _ in &completions {
            let (worker, result, done) = deadline::testkit::recv(
                &rx,
                "rejected AIO callback",
                Duration::from_secs(5),
                "aio dispatch test",
            );
            assert_ne!(worker, caller);
            assert_eq!(result, -libc::EINVAL as isize);
            assert_eq!(done, 0);
            workers.insert(worker);
        }
        for completion in completions {
            assert_eq!(unsafe { rbd_aio_wait_for_complete(completion) }, 0);
            unsafe { rbd_aio_release(completion) };
        }
        assert_eq!(
            workers.len(),
            1,
            "one persistent local-result worker, independent of request count"
        );
    }

    unsafe extern "C" fn reenter(_: *mut c_void, arg: *mut c_void) {
        let tx = unsafe { &*arg.cast::<mpsc::Sender<isize>>() };
        let mut nested = std::ptr::null_mut();
        unsafe {
            rbd_aio_create_completion(std::ptr::null_mut(), None, &mut nested);
            rbd_aio_read(std::ptr::null_mut(), 0, 0, std::ptr::null_mut(), nested);
            rbd_aio_wait_for_complete(nested);
            let _ = tx.send(rbd_aio_get_return_value(nested));
            rbd_aio_release(nested);
        }
    }

    #[test]
    fn rejected_aio_callback_can_submit_and_wait_for_another_rejection() {
        let (tx, rx) = mpsc::channel::<isize>();
        let mut completion = std::ptr::null_mut();
        assert_eq!(
            unsafe {
                rbd_aio_create_completion(
                    (&tx as *const mpsc::Sender<isize>).cast_mut().cast(),
                    Some(reenter),
                    &mut completion,
                )
            },
            0
        );
        assert_eq!(
            unsafe { rbd_aio_read(std::ptr::null_mut(), 0, 0, std::ptr::null_mut(), completion) },
            0
        );
        assert_eq!(
            deadline::testkit::recv(
                &rx,
                "reentrant rejected AIO",
                Duration::from_secs(5),
                "aio dispatch test",
            ),
            -libc::EINVAL as isize
        );
        assert_eq!(unsafe { rbd_aio_wait_for_complete(completion) }, 0);
        unsafe { rbd_aio_release(completion) };
    }
}
