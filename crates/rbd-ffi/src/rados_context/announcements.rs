// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Owned asynchronous header notifications, drained before their contexts close.

use super::{ContextError, ContextOwner, RadosContextPair, Symbols};
use rustyrados::diag;
use std::{
    cell::UnsafeCell,
    ffi::{CString, c_char, c_void},
    ptr,
    sync::{Arc, Mutex},
};

type Callback = Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>;
type Create = unsafe extern "C" fn(*mut c_void, Callback, Callback, *mut *mut c_void) -> i32;
type Notify = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *mut c_void,
    *const c_char,
    i32,
    u64,
    *mut *mut c_char,
    *mut usize,
) -> i32;
type CompletionStatus = unsafe extern "C" fn(*mut c_void) -> i32;

#[derive(Clone, Copy)]
struct Fns {
    create: Create,
    notify: Notify,
    complete: CompletionStatus,
    wait: CompletionStatus,
    result: CompletionStatus,
    release: unsafe extern "C" fn(*mut c_void),
    free: unsafe extern "C" fn(*mut c_char),
}
impl Fns {
    unsafe fn load(symbols: &Symbols) -> Result<Self, ContextError> {
        Ok(Self {
            create: unsafe { symbols.get(b"rados_aio_create_completion\0")? },
            notify: unsafe { symbols.get(b"rados_aio_notify\0")? },
            complete: unsafe { symbols.get(b"rados_aio_is_complete_and_cb\0")? },
            wait: unsafe { symbols.get(b"rados_aio_wait_for_complete_and_cb\0")? },
            result: unsafe { symbols.get(b"rados_aio_get_return_value\0")? },
            release: unsafe { symbols.get(b"rados_aio_release\0")? },
            free: unsafe { symbols.get(b"rados_buffer_free\0")? },
        })
    }
}

struct NotifyIo {
    owner: ContextOwner,
    object: CString,
}
// This private pair's pool, namespace and read/write settings are immutable.
// Only thread-safe provider notify calls use its metadata ioctx. No Rust
// reference to the pair escapes, and its last owner drains accepted work.
unsafe impl Send for NotifyIo {}
unsafe impl Sync for NotifyIo {}

struct Reply {
    data: *mut c_char,
    length: usize,
}

struct Diagnostic {
    io: Arc<NotifyIo>,
    fns: Fns,
}

unsafe extern "C" fn completed(completion: *mut c_void, arg: *mut c_void) {
    let diagnostic = unsafe { &*arg.cast::<Diagnostic>() };
    let status = unsafe { (diagnostic.fns.result)(completion) };
    if status == -libc::ETIMEDOUT {
        diag!(
            "WARNING TIMEOUT RBD header notification exceeded 5s (object={:?})",
            diagnostic.io.object
        );
    } else if status != 0 {
        diag!(
            "WARNING RBD header notification failed ({status}, object={:?})",
            diagnostic.io.object
        );
    }
}

struct Storage {
    diagnostic: Diagnostic,
    reply: UnsafeCell<Reply>,
}

struct Flight {
    fns: Fns,
    completion: *mut c_void,
    storage: Option<Box<Storage>>,
    accepted: bool,
}
// Provider writes the stable reply slots; Rust reads them only after the
// provider's completion-and-callback synchronization. Queue operations serialize
// all Rust access and completion ownership, including release and destruction.
unsafe impl Send for Flight {}

impl Flight {
    fn submit(io: Arc<NotifyIo>, fns: Fns, payload: &[u8]) -> Result<Self, i32> {
        let length = i32::try_from(payload.len()).map_err(|_| -libc::E2BIG)?;
        let mut flight = Self {
            fns,
            completion: ptr::null_mut(),
            storage: Some(Box::new(Storage {
                diagnostic: Diagnostic { io, fns },
                reply: UnsafeCell::new(Reply {
                    data: ptr::null_mut(),
                    length: 0,
                }),
            })),
            accepted: false,
        };
        let diagnostic = ptr::from_ref(
            &flight
                .storage
                .as_ref()
                .expect("notification storage")
                .diagnostic,
        )
        .cast_mut()
        .cast();
        let status =
            unsafe { (fns.create)(diagnostic, Some(completed), None, &mut flight.completion) };
        if status != 0 {
            return Err(status);
        }
        if flight.completion.is_null() {
            return Err(-libc::ENOMEM);
        }
        let storage = flight.storage.as_ref().expect("notification storage");
        let reply = storage.reply.get();
        let status = unsafe {
            (fns.notify)(
                storage.diagnostic.io.owner.metadata,
                storage.diagnostic.io.object.as_ptr(),
                flight.completion,
                payload.as_ptr().cast(),
                length,
                5_000,
                ptr::addr_of_mut!((*reply).data),
                ptr::addr_of_mut!((*reply).length),
            )
        };
        if status != 0 {
            return Err(status);
        }
        flight.accepted = true;
        Ok(flight)
    }

    fn complete(&self) -> bool {
        unsafe { (self.fns.complete)(self.completion) != 0 }
    }

    fn finish(&mut self) -> i32 {
        if self.completion.is_null() {
            return 0;
        }
        if self.accepted {
            let wait = unsafe { (self.fns.wait)(self.completion) };
            if wait != 0 {
                // A failed fence cannot authorize freeing provider-owned output
                // slots, the completion or its ioctx. Keep all three alive.
                std::mem::forget(self.storage.take());
                self.completion = ptr::null_mut();
                diag!(
                    "WARNING RBD header notification drain failed ({wait}); retaining completion/ioctx/reply storage"
                );
                return wait;
            }
        }
        if let Some(storage) = self.storage.take() {
            let data = unsafe { (*storage.reply.get()).data };
            if !data.is_null() {
                unsafe { (self.fns.free)(data) };
            }
        }
        unsafe { (self.fns.release)(self.completion) };
        self.completion = ptr::null_mut();
        0
    }
}
impl Drop for Flight {
    fn drop(&mut self) {
        self.finish();
    }
}

#[derive(Default)]
struct Queue {
    closed: bool,
    pending: Vec<Flight>,
}

pub(super) struct Announcements {
    queue: Mutex<Queue>,
    io: Arc<NotifyIo>,
    fns: Fns,
}
impl Announcements {
    /// Announcements on the format-2 `rbd_header.<image_id>` object.
    pub(super) fn new(
        contexts: &RadosContextPair,
        image_id: &[u8],
    ) -> Result<Arc<Self>, ContextError> {
        let mut object = b"rbd_header.".to_vec();
        object.extend_from_slice(image_id);
        Self::new_with_object(contexts, &object)
    }

    /// Announcements on an explicit header object name (the format-1
    /// `<name>.rbd` watch target).
    pub(super) fn new_with_object(
        contexts: &RadosContextPair,
        object: &[u8],
    ) -> Result<Arc<Self>, ContextError> {
        let fns = unsafe { Fns::load(&contexts.symbols) }?;
        Ok(Arc::new(Self {
            queue: Mutex::default(),
            io: Arc::new(NotifyIo {
                owner: unsafe {
                    ContextOwner::duplicate(contexts.owner.fns, contexts.owner.metadata)
                }?,
                object: CString::new(object).map_err(|_| ContextError::InvalidInput)?,
            }),
            fns,
        }))
    }

    /// Submission/delivery errors are diagnostics, never ownership failure.
    pub(super) fn send(&self, payload: &[u8]) {
        let mut queue = self.queue.lock().unwrap_or_else(|p| p.into_inner());
        if queue.closed {
            diag!("WARNING RBD header notification rejected after notifier shutdown");
            return;
        }
        queue.pending.retain_mut(|flight| {
            if !flight.complete() {
                return true;
            }
            flight.finish();
            false
        });
        match Flight::submit(Arc::clone(&self.io), self.fns, payload) {
            Ok(flight) => queue.pending.push(flight),
            Err(status) => {
                diag!("WARNING RBD header notification submission failed ({status})")
            }
        }
    }

    /// Drain the accepted prefix while retaining admission for later ownership
    /// announcements. Provider callbacks only diagnose completion and never
    /// acquire this queue mutex.
    pub(super) fn flush(&self) -> i32 {
        let mut queue = self.queue.lock().unwrap_or_else(|p| p.into_inner());
        let mut result = 0;
        for flight in &mut queue.pending {
            let status = flight.finish();
            if result == 0 {
                result = status;
            }
        }
        queue.pending.clear();
        result
    }

    /// Stop submissions and drain before unregistering the watch which ACKs them.
    pub(super) fn close(&self) -> i32 {
        let mut queue = self.queue.lock().unwrap_or_else(|p| p.into_inner());
        queue.closed = true;
        let mut result = 0;
        for flight in &mut queue.pending {
            let status = flight.finish();
            if result == 0 {
                result = status;
            }
        }
        queue.pending.clear();
        result
    }
}
impl Drop for Announcements {
    fn drop(&mut self) {
        self.close();
    }
}

impl super::admin_requests::ProgressTransport for Announcements {
    fn send(&self, payload: &[u8]) {
        Announcements::send(self, payload);
    }
    fn close(&self) -> i32 {
        Announcements::close(self)
    }
}

impl RadosContextPair {
    pub(crate) fn admin_progress_transport(
        &self,
        image_id: &[u8],
    ) -> Result<Arc<dyn super::admin_requests::ProgressTransport>, ContextError> {
        Ok(Announcements::new(self, image_id)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        ffi::CStr,
        sync::atomic::{AtomicUsize, Ordering},
    };

    static SERIAL: Mutex<()> = Mutex::new(());
    static MODE: AtomicUsize = AtomicUsize::new(0);
    static WAITS: AtomicUsize = AtomicUsize::new(0);
    static RELEASES: AtomicUsize = AtomicUsize::new(0);
    static FREES: AtomicUsize = AtomicUsize::new(0);
    static DESTROYS: AtomicUsize = AtomicUsize::new(0);
    struct Completion {
        callback: Callback,
        arg: *mut c_void,
        done: bool,
        output: *mut *mut c_char,
        length: *mut usize,
    }
    unsafe extern "C" fn create(
        arg: *mut c_void,
        complete: Callback,
        safe: Callback,
        out: *mut *mut c_void,
    ) -> i32 {
        assert!(!arg.is_null() && complete.is_some() && safe.is_none());
        unsafe {
            out.write(
                Box::into_raw(Box::new(Completion {
                    callback: complete,
                    arg,
                    done: false,
                    output: ptr::null_mut(),
                    length: ptr::null_mut(),
                }))
                .cast(),
            )
        };
        0
    }
    unsafe fn publish(c: &mut Completion) {
        if !c.done {
            unsafe {
                c.output.write(Box::into_raw(Box::new(0x5au8)).cast());
                c.length.write(1);
            }
            c.done = true;
            if let Some(callback) = c.callback {
                unsafe { callback(ptr::from_mut(c).cast(), c.arg) };
            }
        }
    }
    unsafe extern "C" fn notify(
        _io: *mut c_void,
        oid: *const c_char,
        completion: *mut c_void,
        input: *const c_char,
        length: i32,
        timeout: u64,
        output: *mut *mut c_char,
        outlen: *mut usize,
    ) -> i32 {
        assert_eq!(unsafe { CStr::from_ptr(oid) }, c"rbd_header.test");
        assert_eq!(timeout, 5_000);
        assert_eq!(length, 26);
        let payload = unsafe { std::slice::from_raw_parts(input.cast::<u8>(), length as usize) };
        assert!(matches!(
            rustyrbd::decode_header_notify(payload),
            Ok(rustyrbd::HeaderNotify::Acquired(_))
        ));
        if MODE.load(Ordering::Relaxed) == 2 {
            return -libc::EINVAL;
        }
        let completion = unsafe { &mut *completion.cast::<Completion>() };
        completion.output = output;
        completion.length = outlen;
        if MODE.load(Ordering::Relaxed) == 1 {
            unsafe { publish(completion) };
        }
        0
    }
    unsafe extern "C" fn complete(c: *mut c_void) -> i32 {
        i32::from(unsafe { (*c.cast::<Completion>()).done })
    }
    unsafe extern "C" fn wait(c: *mut c_void) -> i32 {
        WAITS.fetch_add(1, Ordering::Relaxed);
        unsafe { publish(&mut *c.cast::<Completion>()) };
        0
    }
    unsafe extern "C" fn result(_: *mut c_void) -> i32 {
        if MODE.load(Ordering::Relaxed) == 3 {
            -libc::ETIMEDOUT
        } else {
            0
        }
    }
    unsafe extern "C" fn release(c: *mut c_void) {
        RELEASES.fetch_add(1, Ordering::Relaxed);
        unsafe { drop(Box::from_raw(c.cast::<Completion>())) };
    }
    unsafe extern "C" fn free(p: *mut c_char) {
        FREES.fetch_add(1, Ordering::Relaxed);
        assert_eq!(unsafe { *p.cast::<u8>() }, 0x5a);
        unsafe { drop(Box::from_raw(p.cast::<u8>())) };
    }
    unsafe extern "C" fn destroy(p: *mut c_void) {
        DESTROYS.fetch_add(1, Ordering::Relaxed);
        unsafe { drop(Box::from_raw(p.cast::<u8>())) };
    }
    fn queue(mode: usize) -> Announcements {
        MODE.store(mode, Ordering::Relaxed);
        for counter in [&WAITS, &RELEASES, &FREES, &DESTROYS] {
            counter.store(0, Ordering::Relaxed);
        }
        let mut fns = super::super::tests::fns();
        fns.destroy = destroy;
        let owner =
            unsafe { ContextOwner::duplicate(fns, ptr::dangling_mut::<u8>().cast()) }.unwrap();
        Announcements {
            queue: Mutex::default(),
            io: Arc::new(NotifyIo {
                owner,
                object: c"rbd_header.test".to_owned(),
            }),
            fns: Fns {
                create,
                notify,
                complete,
                wait,
                result,
                release,
                free,
            },
        }
    }
    fn send(q: &Announcements) {
        q.send(&rustyrbd::encode_lock_acquired(rustyrbd::LockClientId {
            instance: 4,
            watch_cookie: 7,
        }));
    }

    #[test]
    fn accepted_announcement_does_not_wait_and_shutdown_drains_output_before_contexts() {
        let _serial = SERIAL.lock().unwrap();
        let q = queue(0);
        send(&q);
        assert_eq!(WAITS.load(Ordering::Relaxed), 0);
        assert_eq!(RELEASES.load(Ordering::Relaxed), 0);
        assert_eq!(DESTROYS.load(Ordering::Relaxed), 0);
        assert_eq!(q.close(), 0);
        assert_eq!(WAITS.load(Ordering::Relaxed), 1);
        assert_eq!(FREES.load(Ordering::Relaxed), 1);
        assert_eq!(RELEASES.load(Ordering::Relaxed), 1);
        send(&q); // Shutdown rejects new work without creating a completion.
        drop(q);
        assert_eq!(RELEASES.load(Ordering::Relaxed), 1);
        assert_eq!(DESTROYS.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn flush_drains_owned_replies_and_keeps_later_announcements_open() {
        let _serial = SERIAL.lock().unwrap();
        let q = queue(0);
        send(&q);
        assert_eq!(q.flush(), 0);
        assert_eq!(RELEASES.load(Ordering::Relaxed), 1);
        send(&q);
        assert_eq!(q.close(), 0);
        assert_eq!(RELEASES.load(Ordering::Relaxed), 2);
        assert_eq!(FREES.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn completion_before_submission_returns_keeps_reply_slots_stable_and_reaps_once() {
        let _serial = SERIAL.lock().unwrap();
        let q = queue(1);
        send(&q);
        send(&q);
        assert_eq!(FREES.load(Ordering::Relaxed), 1);
        assert_eq!(RELEASES.load(Ordering::Relaxed), 1);
        drop(q);
        assert_eq!(FREES.load(Ordering::Relaxed), 2);
        assert_eq!(RELEASES.load(Ordering::Relaxed), 2);
        assert_eq!(DESTROYS.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn rejected_submission_releases_unsubmitted_completion_without_waiting() {
        let _serial = SERIAL.lock().unwrap();
        let q = queue(2);
        send(&q);
        drop(q);
        assert_eq!(WAITS.load(Ordering::Relaxed), 0);
        assert_eq!(FREES.load(Ordering::Relaxed), 0);
        assert_eq!(RELEASES.load(Ordering::Relaxed), 1);
        assert_eq!(DESTROYS.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn delivery_timeout_is_not_an_ownership_or_drain_failure() {
        let _serial = SERIAL.lock().unwrap();
        let q = queue(3);
        send(&q);
        assert_eq!(q.close(), 0);
        drop(q);
        assert_eq!(FREES.load(Ordering::Relaxed), 1);
        assert_eq!(RELEASES.load(Ordering::Relaxed), 1);
        assert_eq!(DESTROYS.load(Ordering::Relaxed), 2);
    }
}
