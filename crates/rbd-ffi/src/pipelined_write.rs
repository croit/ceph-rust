// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Completion fan-in of a pipelined image write (adr 0532): one image write
//! becomes one asynchronous object write per extent; the last RADOS
//! completion settles the image write.

use std::{
    ffi::c_void,
    sync::{
        Arc, Mutex,
        atomic::{AtomicI32, AtomicU8, AtomicUsize, Ordering},
    },
};

use crate::rados_context::RadosAioFns;

/// Settles one image write with its first error or zero, and whether the
/// application was already acknowledged ([`WriteFanout::try_early_ack`]). It
/// runs on a provider callback thread (or inside a submission call): it must
/// not take the writer mutex or wait for other I/O.
pub(crate) type WriteDone = Box<dyn FnOnce(i32, bool) + Send>;

/// Acknowledgement state of a write (client cache, early ack).
const ACK_NONE: u8 = 0;
/// Early acknowledgement allowed and not yet given.
const ACK_OPEN: u8 = 1;
/// The application was acknowledged before the commit.
const ACK_GIVEN: u8 = 2;
/// The write settled: no acknowledgement can follow.
const ACK_SETTLED: u8 = 3;

/// Shared state of the object writes of one image write.
pub(crate) struct WriteFanout {
    /// Object writes in flight plus one reference held by the submitter, so
    /// a provider that completes inside its submission call cannot settle the
    /// write before every extent was submitted.
    remaining: AtomicUsize,
    /// First negative object result; zero while every write succeeded.
    status: AtomicI32,
    /// Installed when submission ends; runs once, after the last reference.
    done: Mutex<Option<WriteDone>>,
    /// One of `ACK_*`: the single arbiter between the early acknowledgement
    /// by the submitter and the settlement by the last completion.
    ack: AtomicU8,
    aio: RadosAioFns,
}

impl WriteFanout {
    /// `early`: the client cache may acknowledge the application before the
    /// object writes commit.
    pub(crate) fn new(aio: RadosAioFns, early: bool) -> Arc<Self> {
        Arc::new(Self {
            remaining: AtomicUsize::new(1),
            status: AtomicI32::new(0),
            done: Mutex::new(None),
            ack: AtomicU8::new(if early { ACK_OPEN } else { ACK_NONE }),
            aio,
        })
    }

    /// Claim the early acknowledgement: true when the caller must now
    /// complete the application's write with 0. False when early
    /// acknowledgement is not allowed, an object write already failed or the
    /// write already settled (its settlement carries the result instead).
    pub(crate) fn try_early_ack(&self) -> bool {
        self.status.load(Ordering::Acquire) == 0
            && self
                .ack
                .compare_exchange(ACK_OPEN, ACK_GIVEN, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
    }

    /// Account one object write before submitting it. The returned callback
    /// argument owns one reference: [`object_write_done`] or [`Self::complete`]
    /// consumes it exactly once.
    pub(crate) fn begin(self: &Arc<Self>) -> *mut c_void {
        self.remaining.fetch_add(1, Ordering::AcqRel);
        Arc::into_raw(Arc::clone(self)).cast_mut().cast()
    }

    /// Consume one object write's reference with its result; a submission
    /// the provider refused (its callback never runs) completes here too.
    ///
    /// # Safety
    /// `arg` comes from [`Self::begin`] and was not consumed.
    pub(crate) unsafe fn complete(arg: *mut c_void, status: i32) {
        let fanout = unsafe { Arc::from_raw(arg.cast_const().cast::<Self>()) };
        fanout.record(status);
        fanout.release();
    }

    /// End submission: keep the first submission error, install `done` and
    /// drop the submitter's reference.
    pub(crate) fn finish_submission(&self, status: i32, done: WriteDone) {
        self.record(status);
        *self.done.lock().unwrap_or_else(|p| p.into_inner()) = Some(done);
        self.release();
    }

    fn record(&self, status: i32) {
        if status < 0 {
            let _ = self
                .status
                .compare_exchange(0, status, Ordering::AcqRel, Ordering::Acquire);
        }
    }

    fn release(&self) {
        if self.remaining.fetch_sub(1, Ordering::AcqRel) != 1 {
            return;
        }
        let done = self.done.lock().unwrap_or_else(|p| p.into_inner()).take();
        if let Some(done) = done {
            let acked = self.ack.swap(ACK_SETTLED, Ordering::AcqRel) == ACK_GIVEN;
            done(self.status.load(Ordering::Acquire), acked);
        }
    }
}

/// RADOS completion callback of one pipelined object write.
///
/// # Safety
/// `completion` is the callback's live RADOS completion; `arg` comes from
/// [`WriteFanout::begin`] for this completion.
pub(crate) unsafe extern "C" fn object_write_done(completion: *mut c_void, arg: *mut c_void) {
    let status = unsafe {
        let fanout = &*arg.cast_const().cast::<WriteFanout>();
        fanout.aio.take_result(completion)
    };
    unsafe { WriteFanout::complete(arg, status) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    fn fanout() -> (Arc<WriteFanout>, mpsc::Receiver<i32>, WriteDone) {
        let (tx, rx) = mpsc::channel();
        (
            WriteFanout::new(crate::rados_context::unsupported_aio_fns(), false),
            rx,
            Box::new(move |status, _| tx.send(status).unwrap()),
        )
    }

    #[test]
    fn settles_once_after_submission_and_every_object_write() {
        let (fanout, rx, done) = fanout();
        let first = fanout.begin();
        let second = fanout.begin();
        // A provider may complete inside its submission call: no settle yet.
        unsafe { WriteFanout::complete(first, 0) };
        fanout.finish_submission(0, done);
        assert!(rx.try_recv().is_err());
        unsafe { WriteFanout::complete(second, 0) };
        assert_eq!(rx.try_recv(), Ok(0));
        assert!(rx.try_recv().is_err());
        assert_eq!(Arc::strong_count(&fanout), 1);
    }

    #[test]
    fn keeps_the_first_error_of_objects_and_submission() {
        let (fanout, rx, done) = fanout();
        let first = fanout.begin();
        let refused = fanout.begin();
        unsafe { WriteFanout::complete(refused, -libc::ENOMEM) };
        fanout.finish_submission(-libc::ENOMEM, done);
        unsafe { WriteFanout::complete(first, -libc::EIO) };
        assert_eq!(rx.try_recv(), Ok(-libc::ENOMEM));
    }

    #[test]
    fn settles_at_submission_end_when_objects_completed_first() {
        let (fanout, rx, done) = fanout();
        let only = fanout.begin();
        unsafe { WriteFanout::complete(only, 0) };
        assert!(rx.try_recv().is_err());
        fanout.finish_submission(0, done);
        assert_eq!(rx.try_recv(), Ok(0));
    }

    fn early_fanout() -> (Arc<WriteFanout>, mpsc::Receiver<(i32, bool)>, WriteDone) {
        let (tx, rx) = mpsc::channel();
        (
            WriteFanout::new(crate::rados_context::unsupported_aio_fns(), true),
            rx,
            Box::new(move |status, acked| tx.send((status, acked)).unwrap()),
        )
    }

    #[test]
    fn early_ack_precedes_the_settlement_and_is_reported_to_it() {
        let (fanout, rx, done) = early_fanout();
        let object = fanout.begin();
        fanout.finish_submission(0, done);
        assert!(fanout.try_early_ack());
        assert!(!fanout.try_early_ack(), "one acknowledgement only");
        assert!(rx.try_recv().is_err());
        unsafe { WriteFanout::complete(object, -libc::EIO) };
        assert_eq!(rx.try_recv(), Ok((-libc::EIO, true)));
    }

    #[test]
    fn a_write_settled_before_the_ack_attempt_is_not_acknowledged_early() {
        let (fanout, rx, done) = early_fanout();
        let object = fanout.begin();
        fanout.finish_submission(0, done);
        unsafe { WriteFanout::complete(object, 0) };
        assert_eq!(rx.try_recv(), Ok((0, false)));
        assert!(!fanout.try_early_ack());
    }

    #[test]
    fn a_failed_object_write_is_never_acknowledged_early() {
        let (fanout, rx, done) = early_fanout();
        let object = fanout.begin();
        let refused = fanout.begin();
        unsafe { WriteFanout::complete(refused, -libc::EINVAL) };
        fanout.finish_submission(-libc::EINVAL, done);
        assert!(!fanout.try_early_ack());
        unsafe { WriteFanout::complete(object, 0) };
        assert_eq!(rx.try_recv(), Ok((-libc::EINVAL, false)));
    }

    #[test]
    fn a_write_without_early_permission_is_never_acknowledged_early() {
        let (fanout, rx, done) = fanout();
        let object = fanout.begin();
        fanout.finish_submission(0, done);
        assert!(!fanout.try_early_ack());
        unsafe { WriteFanout::complete(object, 0) };
        assert_eq!(rx.try_recv(), Ok(0));
    }
}
