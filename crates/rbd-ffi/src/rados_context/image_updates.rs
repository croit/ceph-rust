// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Stable image-local update subscriptions, independent of provider watches.

mod executor;
mod quiesce;
pub(crate) use quiesce::QuiesceWatchers;
pub(super) enum UpdateAck {
    Provider(super::update_watch::PendingNotify),
    #[cfg(feature = "experimental-write")]
    Header(super::header_watch::HeaderUpdateAck),
    #[cfg(test)]
    Test(Box<dyn FnOnce(Option<i32>) + Send>),
}
impl UpdateAck {
    fn respond_blocked(self) {
        match self {
            Self::Provider(ack) => ack.respond(None),
            #[cfg(feature = "experimental-write")]
            Self::Header(ack) => ack.respond_blocked(),
            #[cfg(test)]
            Self::Test(callback) => callback(None),
        }
    }
    fn respond(self, response: Option<i32>) {
        match self {
            Self::Provider(ack) => ack.respond(response),
            #[cfg(feature = "experimental-write")]
            Self::Header(ack) => ack.respond(response),
            #[cfg(test)]
            Self::Test(callback) => callback(response),
        }
    }
    fn discard(self) {
        match self {
            Self::Provider(ack) => ack.discard(),
            #[cfg(feature = "experimental-write")]
            Self::Header(ack) => ack.discard(),
            #[cfg(test)]
            Self::Test(callback) => callback(None),
        }
    }
}
use executor::{Executor, Job};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    ffi::c_void,
    sync::{
        Arc, Condvar, Mutex, OnceLock,
        atomic::{AtomicPtr, AtomicU64, AtomicUsize, Ordering},
    },
};

pub type UpdateCallback = unsafe extern "C" fn(*mut c_void);

struct CallbackRecord {
    callback: UpdateCallback,
    arg: AtomicPtr<c_void>,
}

struct CallbackSlot {
    handle: u64,
    record: CallbackRecord,
    pending: AtomicUsize,
}

#[derive(Default)]
struct WatcherState {
    entries: BTreeMap<u64, Arc<CallbackSlot>>,
    accepted: usize,
}

#[derive(Default)]
struct CallbackRegistry {
    state: Mutex<WatcherState>,
    done: Condvar,
}

pub(super) enum UpdateAdmission {
    Queued,
    Blocked,
}

struct AcceptedCallback {
    registry: Arc<CallbackRegistry>,
    slot: Arc<CallbackSlot>,
}
impl Drop for AcceptedCallback {
    fn drop(&mut self) {
        let mut state = self
            .registry
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        self.slot.pending.fetch_sub(1, Ordering::AcqRel);
        state.accepted -= 1;
        self.registry.done.notify_all();
    }
}

#[derive(Default)]
struct LifecycleState {
    closing: bool,
    closed: bool,
    close_status: i32,
}

/// One image's persistent local callback registry and execution strand.
pub(crate) struct ImageUpdates {
    token: usize,
    owner_tag: AtomicUsize,
    callbacks: Arc<CallbackRegistry>,
    executor: Executor,
    lifecycle: Mutex<LifecycleState>,
    lifecycle_done: Condvar,
    generation: AtomicU64,
    close_check: OnceLock<Arc<dyn Fn() -> bool + Send + Sync>>,
    quiesce: Arc<QuiesceWatchers>,
    /// Public update-watch handle counter of this open image. Stock librbd
    /// keeps one per image handle, starts at 0 and increments per registration.
    next_handle: AtomicU64,
}
impl std::fmt::Debug for ImageUpdates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImageUpdates")
            .field("token", &self.token)
            .finish_non_exhaustive()
    }
}
thread_local! {
    static DISPATCH_TOKENS: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
    static DISPATCH_OWNERS: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
    static DISPATCH_HANDLES: RefCell<Vec<(usize,u64)>> = const { RefCell::new(Vec::new()) };
}
static NEXT_TOKEN: AtomicUsize = AtomicUsize::new(1);

impl ImageUpdates {
    pub(crate) fn new(owner: usize) -> Result<Arc<Self>, i32> {
        let token = NEXT_TOKEN
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                current.checked_add(1)
            })
            .map_err(|_| -libc::EOVERFLOW)?;
        Ok(Arc::new(Self {
            token,
            owner_tag: AtomicUsize::new(owner),
            callbacks: Arc::new(CallbackRegistry::default()),
            executor: Executor::new()?,
            lifecycle: Mutex::new(LifecycleState::default()),
            lifecycle_done: Condvar::new(),
            generation: AtomicU64::new(0),
            close_check: OnceLock::new(),
            quiesce: QuiesceWatchers::new(owner),
            next_handle: AtomicU64::new(0),
        }))
    }
    /// Bind the published image's committed-close boundary. A provisional
    /// asynchronous close can still fail admission and must not suppress events.
    pub(crate) fn bind_close_check(
        &self,
        check: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<(), i32> {
        self.close_check.set(check).map_err(|_| -libc::EINVAL)
    }

    fn image_close_committed(&self) -> bool {
        self.close_check.get().is_some_and(|check| check())
    }

    /// Metadata invalidation sequence, advanced before any callback is queued,
    /// including updates accepted without registered subscribers.
    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Invalidate local metadata without publishing an outer success callback.
    /// Used after a committed intermediate metadata stage that may still fail.
    pub(crate) fn mark_metadata_dirty(&self) -> Result<(), i32> {
        self.generation
            .try_update(Ordering::AcqRel, Ordering::Acquire, |generation| {
                generation.checked_add(1)
            })
            .map(|_| ())
            .map_err(|_| -libc::EOVERFLOW)
    }

    #[cfg(feature = "experimental-write")]
    pub(crate) fn mark_metadata_dirty_if_current(&self, expected: u64) -> Result<u64, i32> {
        let next = expected.checked_add(1).ok_or(-libc::EOVERFLOW)?;
        self.generation
            .compare_exchange(expected, next, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| next)
            .map_err(|_| -libc::EAGAIN)
    }

    /// Stable logical image identity independent of the replaceable watch slot.
    #[cfg(test)]
    pub(super) fn bind_owner(&self, owner: usize) {
        self.owner_tag.store(owner, Ordering::Release);
    }

    pub(crate) fn dispatching_owner(owner: usize) -> bool {
        owner != 0
            && (DISPATCH_OWNERS.with(|owners| owners.borrow().contains(&owner))
                || QuiesceWatchers::dispatching_owner(owner))
    }

    pub(crate) fn quiesce_watchers(&self) -> Arc<QuiesceWatchers> {
        Arc::clone(&self.quiesce)
    }

    pub(super) fn quiesce(&self, id: rustyrbd::AsyncRequestId, ack: UpdateAck) {
        // HeaderWatch's transport gate closes after accepted image operations
        // drain. Committed image close must stop new callbacks before that.
        // Registry close also serializes the subsequent transport-drain race.
        if self.notifications_blocked() {
            ack.respond_blocked();
            return;
        }
        self.quiesce.quiesce(id, ack);
    }

    pub(super) fn unquiesce(&self, id: rustyrbd::AsyncRequestId) {
        self.quiesce.unquiesce(id);
    }

    pub(super) fn notifications_blocked(&self) -> bool {
        let lifecycle = self.lifecycle.lock().unwrap_or_else(|p| p.into_inner());
        lifecycle.closing || lifecycle.closed || self.image_close_committed()
    }

    pub(super) fn queue_update(
        self: &Arc<Self>,
        ack: Option<UpdateAck>,
    ) -> Result<UpdateAdmission, i32> {
        self.queue_update_with_close_policy(ack, false)
    }

    fn queue_update_with_close_policy(
        self: &Arc<Self>,
        ack: Option<UpdateAck>,
        accepted_before_close: bool,
    ) -> Result<UpdateAdmission, i32> {
        let lifecycle = self.lifecycle.lock().unwrap_or_else(|p| p.into_inner());
        if lifecycle.closing
            || lifecycle.closed
            || (!accepted_before_close && self.image_close_committed())
        {
            drop(lifecycle);
            if let Some(ack) = ack {
                ack.respond_blocked();
            }
            return Ok(UpdateAdmission::Blocked);
        }
        if let Err(status) = self.mark_metadata_dirty() {
            drop(lifecycle);
            if let Some(ack) = ack {
                ack.respond(Some(status));
            }
            return Err(status);
        }
        let mut state = self
            .callbacks
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let callbacks = state
            .entries
            .values()
            .map(|slot| {
                slot.pending.fetch_add(1, Ordering::AcqRel);
                AcceptedCallback {
                    registry: Arc::clone(&self.callbacks),
                    slot: Arc::clone(slot),
                }
            })
            .collect::<Vec<_>>();
        state.accepted += callbacks.len();
        let queued = self.executor.enqueue(Job {
            callbacks,
            updates: Arc::clone(self),
            ack,
        });
        drop(state);
        drop(lifecycle);
        queued.map(|()| UpdateAdmission::Queued).map_err(|job| {
            // Rejected records settle their counts outside the registry lock.
            drop(job);
            -libc::ESHUTDOWN
        })
    }

    #[cfg(feature = "experimental-write")]
    pub(crate) fn publish_update(self: &Arc<Self>) -> i32 {
        self.publish_update_with_close_policy(false)
    }

    /// Publish a committed mutation that already holds a DATA activity pin.
    /// Image close waits for that pin before closing this publisher, so its
    /// final invalidation remains part of the accepted operation.
    #[cfg(feature = "experimental-write")]
    pub(crate) fn publish_accepted_update(self: &Arc<Self>) -> i32 {
        self.publish_update_with_close_policy(true)
    }

    #[cfg(feature = "experimental-write")]
    fn publish_update_with_close_policy(self: &Arc<Self>, accepted_before_close: bool) -> i32 {
        match self.queue_update_with_close_policy(None, accepted_before_close) {
            Ok(UpdateAdmission::Queued) => 0,
            Ok(UpdateAdmission::Blocked) => -libc::ESHUTDOWN,
            Err(status) => status,
        }
    }

    #[cfg(test)]
    pub(super) fn dispatch(self: &Arc<Self>) {
        self.queue_update(None).unwrap();
        self.executor.flush();
    }

    #[cfg(test)]
    pub(super) fn flush(&self) {
        self.executor.flush();
    }

    fn run_callbacks(&self, callbacks: Vec<AcceptedCallback>) {
        let owner = self.owner_tag.load(Ordering::Acquire);
        DISPATCH_OWNERS.with(|owners| owners.borrow_mut().push(owner));
        for accepted in callbacks {
            let slot = &accepted.slot;
            DISPATCH_HANDLES.with(|handles| handles.borrow_mut().push((self.token, slot.handle)));
            unsafe { (slot.record.callback)(slot.record.arg.load(Ordering::Relaxed)) };
            DISPATCH_HANDLES.with(|handles| {
                let popped = handles.borrow_mut().pop();
                debug_assert_eq!(popped, Some((self.token, slot.handle)));
            });
        }
        DISPATCH_OWNERS.with(|owners| {
            let popped = owners.borrow_mut().pop();
            debug_assert_eq!(popped, Some(owner));
        });
    }

    fn dispatching_on_this_thread(&self) -> bool {
        DISPATCH_TOKENS.with(|tokens| tokens.borrow().contains(&self.token))
    }

    /// Whether this thread is currently dispatching this watch's callbacks.
    pub(crate) fn is_dispatching_callback(&self) -> bool {
        self.dispatching_on_this_thread()
    }

    /// Whether this thread is running any image update callback. A provider
    /// cluster flush is cluster-wide, so a different image's callback is also
    /// a reentrant teardown context for a header watch on this thread.
    #[cfg(feature = "experimental-write")]
    pub(crate) fn dispatching_callback_on_this_thread() -> bool {
        DISPATCH_TOKENS.with(|tokens| !tokens.borrow().is_empty())
    }

    #[cfg(all(test, feature = "experimental-write"))]
    pub(super) fn with_callback_marker_for_test(&self, callback: impl FnOnce()) {
        DISPATCH_TOKENS.with(|tokens| tokens.borrow_mut().push(self.token));
        callback();
        DISPATCH_TOKENS.with(|tokens| {
            let popped = tokens.borrow_mut().pop();
            debug_assert_eq!(popped, Some(self.token));
        });
    }

    fn admission_status_for(&self, state: &LifecycleState) -> i32 {
        if state.closed {
            if state.close_status != 0 {
                state.close_status
            } else {
                -libc::ESHUTDOWN
            }
        } else if state.closing || self.image_close_committed() {
            -libc::ESHUTDOWN
        } else {
            0
        }
    }

    fn removal_status(&self) -> i32 {
        let state = self.lifecycle.lock().unwrap_or_else(|p| p.into_inner());
        if state.closed || state.closing || self.image_close_committed() {
            -libc::ESHUTDOWN
        } else {
            0
        }
    }

    /// Register one callback, returning this image's next update-watch handle.
    /// Handles start at 0 per open image and are never reused.
    pub fn register(&self, callback: UpdateCallback, arg: *mut c_void) -> Result<u64, i32> {
        let lifecycle = self.lifecycle.lock().unwrap_or_else(|p| p.into_inner());
        let status = self.admission_status_for(&lifecycle);
        if status != 0 {
            return Err(status);
        }
        let handle = self
            .next_handle
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                current.checked_add(1)
            })
            .map_err(|_| -libc::EOVERFLOW)?;
        let slot = Arc::new(CallbackSlot {
            handle,
            pending: AtomicUsize::new(0),
            record: CallbackRecord {
                callback,
                arg: AtomicPtr::new(arg),
            },
        });
        {
            let mut state = self
                .callbacks
                .state
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            state.entries.insert(handle, slot);
        }
        drop(lifecycle);
        Ok(handle)
    }

    /// Remove the watcher identified by its opaque handle.
    /// Returns `-ENOENT` for an unknown handle. Accepted invocations drain
    /// before external return. Reentrant removal returns `-EDEADLK` without
    /// removing the registration if another accepted invocation must finish.
    pub fn unregister(&self, handle: u64) -> i32 {
        let status = self.removal_status();
        if status != 0 {
            return status;
        }
        let mut state = self
            .callbacks
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let Some(slot) = state.entries.get(&handle) else {
            return -libc::ENOENT;
        };
        let pending = slot.pending.load(Ordering::Acquire);
        let current = DISPATCH_HANDLES.with(|handles| {
            handles
                .borrow()
                .iter()
                .rev()
                .find_map(|&(token, current)| (token == self.token).then_some(current))
        });
        if self.dispatching_on_this_thread() && pending > usize::from(current == Some(handle)) {
            // Waiting for another accepted callback on this dispatch thread
            // can deadlock. Returning success would let its caller free live
            // callback storage. Preserve the registration on this error.
            return -libc::EDEADLK;
        }
        let slot = state.entries.remove(&handle).expect("registered callback");
        if current != Some(handle) {
            while slot.pending.load(Ordering::Acquire) != 0 {
                state = self
                    .callbacks
                    .done
                    .wait(state)
                    .unwrap_or_else(|p| p.into_inner());
            }
        }
        0
    }

    /// The number of registered callbacks.
    #[cfg(test)]
    pub(super) fn count(&self) -> usize {
        self.callbacks
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .entries
            .len()
    }

    /// Stop image-local admission and drain all accepted callback/ACK jobs.
    pub fn close(&self) -> i32 {
        if self.dispatching_on_this_thread() {
            return -libc::EDEADLK;
        }
        {
            let mut state = self.lifecycle.lock().unwrap_or_else(|p| p.into_inner());
            if state.closed {
                return state.close_status;
            }
            if state.closing {
                while !state.closed {
                    state = self
                        .lifecycle_done
                        .wait(state)
                        .unwrap_or_else(|p| p.into_inner());
                }
                return state.close_status;
            }
            state.closing = true;
        }
        self.callbacks
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entries
            .clear();
        let quiesce_status = self.quiesce.close();
        let executor_status = self.executor.close();
        let status = if quiesce_status != 0 {
            quiesce_status
        } else {
            executor_status
        };
        {
            let mut callbacks = self
                .callbacks
                .state
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            while callbacks.accepted != 0 {
                callbacks = self
                    .callbacks
                    .done
                    .wait(callbacks)
                    .unwrap_or_else(|p| p.into_inner());
            }
        }
        let mut state = self.lifecycle.lock().unwrap_or_else(|p| p.into_inner());
        state.closed = true;
        state.close_status = status;
        self.lifecycle_done.notify_all();
        status
    }

    #[cfg(test)]
    pub(super) fn detach_for_test(&self) {
        self.callbacks
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entries
            .clear();
    }
}
impl Drop for ImageUpdates {
    fn drop(&mut self) {
        if self.dispatching_on_this_thread() {
            // A final job has already retired its accepted records. Stop and
            // detach the calling worker instead of joining itself.
            self.executor.close();
        } else {
            self.close();
        }
    }
}
fn retire_callback(state: Arc<ImageUpdates>) {
    let token = state.token;
    drop(state);
    DISPATCH_TOKENS.with(|tokens| {
        let popped = tokens.borrow_mut().pop();
        debug_assert_eq!(popped, Some(token));
    });
}

#[cfg(test)]
mod handle_tests {
    use super::*;

    unsafe extern "C" fn noop_callback(_arg: *mut c_void) {}

    #[test]
    fn update_and_quiesce_handles_are_per_image_counters_from_zero() {
        let first = ImageUpdates::new(0).unwrap();
        let second = ImageUpdates::new(0).unwrap();
        let register = |updates: &Arc<ImageUpdates>| {
            updates
                .register(noop_callback, std::ptr::null_mut())
                .unwrap()
        };
        assert_eq!(register(&first), 0);
        assert_eq!(register(&first), 1);
        assert_eq!(register(&second), 0);
        assert_eq!(register(&second), 1);
        assert_eq!(first.unregister(2), -libc::ENOENT);
        assert_eq!(second.unregister(2), -libc::ENOENT);
        // The quiesce kind owns a separate counter on the same open image.
        let quiesce = first.quiesce_watchers();
        let register_quiesce = || {
            quiesce
                .register(None, None, std::ptr::null_mut(), |_| {})
                .unwrap()
        };
        assert_eq!(register_quiesce(), 0);
        assert_eq!(register_quiesce(), 1);
        assert_eq!(quiesce.unregister(2), -libc::ENOENT);
        assert_eq!(quiesce.unregister(0), 0);
        assert_eq!(
            register_quiesce(),
            2,
            "a removed handle must not be reissued"
        );
        assert_eq!(quiesce.unregister(1), 0);
        assert_eq!(quiesce.unregister(2), 0);
    }
}

#[cfg(test)]
mod generation_tests {
    use super::*;

    #[test]
    fn subscriber_free_updates_invalidate_before_dispatch_and_close_blocks_new_updates() {
        let updates = ImageUpdates::new(0).unwrap();
        assert_eq!(updates.generation.load(Ordering::Acquire), 0);
        assert!(matches!(
            updates.queue_update(None),
            Ok(UpdateAdmission::Queued)
        ));
        assert_eq!(updates.generation.load(Ordering::Acquire), 1);
        assert_eq!(updates.close(), 0);
        assert!(matches!(
            updates.queue_update(None),
            Ok(UpdateAdmission::Blocked)
        ));
        assert_eq!(updates.generation.load(Ordering::Acquire), 1);
    }
}
