// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Image-local quiesce callbacks and full-identity header request lifetimes.

use super::{UpdateAck, UpdateCallback};
use rustyrados::diag;
use rustyrbd::AsyncRequestId;
use std::{
    cell::RefCell,
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    ffi::c_void,
    sync::{
        Arc, Condvar, Mutex, OnceLock, Weak,
        atomic::{AtomicPtr, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

const UNQUIESCE_AFTER: Duration = Duration::from_secs(10);
const CACHE_RETENTION: Duration = Duration::from_secs(600);
fn images() -> &'static Mutex<HashMap<usize, Weak<QuiesceWatchers>>> {
    static IMAGES: OnceLock<Mutex<HashMap<usize, Weak<QuiesceWatchers>>>> = OnceLock::new();
    IMAGES.get_or_init(|| Mutex::new(HashMap::new()))
}
thread_local! {
    static DISPATCH: RefCell<Vec<(usize, u64)>> = const { RefCell::new(Vec::new()) };
}

struct Slot {
    handle: u64,
    quiesce: Option<UpdateCallback>,
    unquiesce: Option<UpdateCallback>,
    arg: AtomicPtr<c_void>,
    /// Accessed only with State locked, including queued callback reservations.
    invocations: std::sync::atomic::AtomicUsize,
}
struct Cached {
    result: i32,
    refreshed: Instant,
}
struct Cycle {
    id: AsyncRequestId,
    pending: HashSet<u64>,
    succeeded: HashSet<u64>,
    result: i32,
    deadline: Option<Instant>,
    release: bool,
}
#[derive(Default)]
struct State {
    entries: BTreeMap<u64, Arc<Slot>>,
    pending: HashMap<AsyncRequestId, UpdateAck>,
    queue: VecDeque<AsyncRequestId>,
    completed: HashMap<AsyncRequestId, Cached>,
    active: Option<Cycle>,
    running: bool,
    closing: bool,
}

pub(crate) struct QuiesceWatchers {
    owner: usize,
    image: std::sync::atomic::AtomicUsize,
    state: Mutex<State>,
    changed: Condvar,
    /// Public quiesce-watch handle counter of this open image. Stock librbd
    /// keeps one per image handle (separate from the update counter), starts
    /// at 0 and increments per registration.
    next_handle: AtomicU64,
}
impl std::fmt::Debug for QuiesceWatchers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuiesceWatchers").finish_non_exhaustive()
    }
}

struct Invocation {
    registry: Arc<QuiesceWatchers>,
    slot: Arc<Slot>,
}
impl Invocation {
    fn invoke(&self, quiesce: bool) {
        let callback = if quiesce {
            self.slot.quiesce
        } else {
            self.slot.unquiesce
        };
        if let Some(callback) = callback {
            DISPATCH.with(|stack| {
                stack
                    .borrow_mut()
                    .push((self.registry.owner, self.slot.handle))
            });
            // C callback/arg ownership lasts through unregister's invocation
            // fence. Calling applications must not unwind through the C ABI.
            unsafe { callback(self.slot.arg.load(Ordering::Relaxed)) };
            DISPATCH.with(|stack| {
                stack.borrow_mut().pop();
            });
        } else if quiesce {
            // The reference accepts then dereferences null. A safe empty
            // subscription completes successfully instead of crashing.
            self.registry.complete(self.slot.handle, 0);
        }
    }
}
impl Drop for Invocation {
    fn drop(&mut self) {
        let _state = self
            .registry
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        self.slot.invocations.fetch_sub(1, Ordering::Relaxed);
        self.registry.changed.notify_all();
    }
}

enum Action {
    Callbacks(Vec<Invocation>, bool),
    Reply(UpdateAck, i32),
}

impl QuiesceWatchers {
    pub(crate) fn new(owner: usize) -> Arc<Self> {
        Arc::new(Self {
            owner,
            image: std::sync::atomic::AtomicUsize::new(0),
            state: Mutex::new(State::default()),
            changed: Condvar::new(),
            next_handle: AtomicU64::new(0),
        })
    }
    /// Bind the opaque C image address without retaining/dereferencing it.
    /// Completion during close reaches this independent owner, avoiding a
    /// concurrent borrow of the ImageHandle being consumed by shutdown.
    pub(crate) fn bind_image(self: &Arc<Self>, image: usize) {
        self.image.store(image, Ordering::Release);
        images()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(image, Arc::downgrade(self));
    }
    pub(crate) fn complete_image(image: usize, handle: u64, result: i32) {
        let registry = images()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&image)
            .and_then(Weak::upgrade);
        if let Some(registry) = registry {
            registry.complete(handle, result);
        }
    }
    pub(crate) fn dispatching_owner(owner: usize) -> bool {
        DISPATCH.with(|stack| stack.borrow().iter().any(|&(current, _)| current == owner))
    }
    pub(crate) fn register(
        &self,
        quiesce: Option<UpdateCallback>,
        unquiesce: Option<UpdateCallback>,
        arg: *mut c_void,
        publish: impl FnOnce(u64),
    ) -> Result<u64, i32> {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.closing {
            return Err(-libc::ESHUTDOWN);
        }
        let handle = self
            .next_handle
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| -libc::EOVERFLOW)?;
        // The application must have its completion token before any worker
        // can observe this callback. Publish under the same admission lock.
        publish(handle);
        state.entries.insert(
            handle,
            Arc::new(Slot {
                handle,
                quiesce,
                unquiesce,
                arg: AtomicPtr::new(arg),
                invocations: std::sync::atomic::AtomicUsize::new(0),
            }),
        );
        Ok(handle)
    }
    pub(crate) fn unregister(&self, handle: u64) -> i32 {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let Some(slot) = state.entries.get(&handle).cloned() else {
            return -libc::ENOENT;
        };
        let current = DISPATCH.with(|stack| stack.borrow().last().copied());
        let self_call = current == Some((self.owner, handle));
        if Self::dispatching_owner(self.owner)
            && slot.invocations.load(Ordering::Relaxed) > usize::from(self_call)
        {
            return -libc::EDEADLK;
        }
        state.entries.remove(&handle);
        self.changed.notify_all();
        if !self_call {
            while slot.invocations.load(Ordering::Relaxed) != 0 {
                state = self.changed.wait(state).unwrap_or_else(|p| p.into_inner());
            }
        }
        0
    }
    /// Validate active-cycle membership, including an already removed watcher.
    /// Duplicate and unrelated completions cannot consume another callback.
    pub(crate) fn complete(&self, handle: u64, result: i32) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(cycle) = &mut state.active
            && cycle.deadline.is_none()
            && cycle.pending.remove(&handle)
        {
            if result < 0 {
                cycle.result = result;
            } else {
                cycle.succeeded.insert(handle);
            }
            self.changed.notify_all();
        }
    }
    pub(super) fn quiesce(self: &Arc<Self>, id: AsyncRequestId, ack: UpdateAck) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.closing {
            drop(state);
            ack.respond_blocked();
            return;
        }
        if let Some(cached) = state.completed.get_mut(&id) {
            cached.refreshed = Instant::now();
            let result = cached.result;
            if let Some(cycle) = &mut state.active
                && cycle.id == id
                && cycle.deadline.is_some()
            {
                cycle.deadline = Some(Instant::now() + UNQUIESCE_AFTER);
            }
            self.changed.notify_all();
            drop(state);
            ack.respond(Some(result));
            return;
        }
        if let Some(old) = state.pending.insert(id, ack) {
            drop(state);
            old.discard();
            return;
        }
        state.queue.push_back(id);
        if state.running {
            self.changed.notify_all();
            return;
        }
        state.running = true;
        drop(state);
        let registry = Arc::clone(self);
        if let Err(error) = std::thread::Builder::new()
            .name("rustyrbd-quiesce".into())
            .spawn(move || {
                Worker {
                    registry,
                    finished: false,
                }
                .run()
            })
        {
            let status = -error.raw_os_error().unwrap_or(libc::EIO);
            diag!("WARNING RBD quiesce worker could not start ({error})");
            self.fail_worker(status);
        }
    }
    pub(super) fn unquiesce(&self, id: AsyncRequestId) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(cached) = state.completed.get_mut(&id) {
            cached.refreshed = Instant::now();
            if let Some(cycle) = &mut state.active
                && cycle.id == id
            {
                cycle.release = true;
                self.changed.notify_all();
            }
        }
    }
    pub(crate) fn close(&self) -> i32 {
        if Self::dispatching_owner(self.owner) {
            return -libc::EDEADLK;
        }
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.closing = true;
        self.changed.notify_all();
        // Application completion, unlike return from the callback, is the
        // quiesce boundary. Close must leave the image/token valid for it.
        while state.running {
            state = self.changed.wait(state).unwrap_or_else(|p| p.into_inner());
        }
        state.entries.clear();
        state.completed.clear();
        self.unbind_image();
        0
    }
    fn unbind_image(&self) {
        let image = self.image.swap(0, Ordering::AcqRel);
        if image != 0 {
            let mut images = images().lock().unwrap_or_else(|p| p.into_inner());
            if images
                .get(&image)
                .is_some_and(|weak| std::ptr::eq(weak.as_ptr(), self))
            {
                images.remove(&image);
            }
        }
    }
    fn reserve_callbacks(
        self: &Arc<Self>,
        state: &State,
        selected: Option<&HashSet<u64>>,
    ) -> Vec<Invocation> {
        state
            .entries
            .values()
            .filter(|slot| selected.is_none_or(|handles| handles.contains(&slot.handle)))
            .map(|slot| {
                slot.invocations.fetch_add(1, Ordering::Relaxed);
                Invocation {
                    registry: Arc::clone(self),
                    slot: Arc::clone(slot),
                }
            })
            .collect()
    }
    fn next(self: &Arc<Self>) -> Option<Action> {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            if let Some(mut cycle) = state.active.take() {
                if cycle.deadline.is_none() && cycle.pending.is_empty() {
                    let now = Instant::now();
                    cycle.deadline = Some(now + UNQUIESCE_AFTER);
                    state
                        .completed
                        .retain(|_, cached| now.duration_since(cached.refreshed) < CACHE_RETENTION);
                    state.completed.insert(
                        cycle.id,
                        Cached {
                            result: cycle.result,
                            refreshed: now,
                        },
                    );
                    let ack = state.pending.remove(&cycle.id);
                    let result = cycle.result;
                    state.active = Some(cycle);
                    if let Some(ack) = ack {
                        return Some(Action::Reply(ack, result));
                    }
                    continue;
                }
                if let Some(deadline) = cycle.deadline {
                    if cycle.release || state.closing || Instant::now() >= deadline {
                        if !cycle.release && !state.closing {
                            diag!(
                                "WARNING TIMEOUT RBD quiesce release exceeded 10s (id={:?})",
                                cycle.id
                            );
                        }
                        return Some(Action::Callbacks(
                            self.reserve_callbacks(&state, Some(&cycle.succeeded)),
                            false,
                        ));
                    }
                    state.active = Some(cycle);
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    let (next, _) = self
                        .changed
                        .wait_timeout(state, remaining)
                        .unwrap_or_else(|p| p.into_inner());
                    state = next;
                } else {
                    state.active = Some(cycle);
                    state = self.changed.wait(state).unwrap_or_else(|p| p.into_inner());
                }
            } else if let Some(id) = state.queue.pop_front() {
                let callbacks = self.reserve_callbacks(&state, None);
                state.active = Some(Cycle {
                    id,
                    pending: callbacks
                        .iter()
                        .map(|callback| callback.slot.handle)
                        .collect(),
                    succeeded: HashSet::new(),
                    result: 0,
                    deadline: None,
                    release: false,
                });
                return Some(Action::Callbacks(callbacks, true));
            } else {
                state.running = false;
                self.changed.notify_all();
                return None;
            }
        }
    }
    fn fail_worker(&self, status: i32) {
        let pending = {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            state.running = false;
            state.closing = true;
            state.active = None;
            state.queue.clear();
            self.changed.notify_all();
            std::mem::take(&mut state.pending)
        };
        for (_, ack) in pending {
            ack.respond(Some(status));
        }
    }
}
impl Drop for QuiesceWatchers {
    fn drop(&mut self) {
        self.unbind_image();
    }
}
struct Worker {
    registry: Arc<QuiesceWatchers>,
    finished: bool,
}
impl Worker {
    fn run(mut self) {
        while let Some(action) = self.registry.next() {
            match action {
                Action::Callbacks(callbacks, quiesce) => {
                    for callback in callbacks {
                        callback.invoke(quiesce);
                    }
                }
                Action::Reply(ack, result) => ack.respond(Some(result)),
            }
        }
        self.finished = true;
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        if !self.finished {
            diag!("WARNING RBD quiesce worker exited before callback retirement");
            self.registry.fail_worker(-libc::EIO);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{self, Receiver, Sender};

    const ID: AsyncRequestId = AsyncRequestId {
        client: rustyrbd::LockClientId {
            instance: 11,
            watch_cookie: 22,
        },
        sequence: 33,
    };
    struct Probe {
        events: Sender<char>,
        hold: Mutex<Option<Receiver<()>>>,
    }
    unsafe extern "C" fn q(arg: *mut c_void) {
        let probe = unsafe { &*arg.cast::<Probe>() };
        let _ = probe.events.send('Q');
        if let Some(hold) = probe.hold.lock().unwrap_or_else(|p| p.into_inner()).take()
            && hold.recv_timeout(Duration::from_secs(5)).is_err()
        {
            rustyrados::diag!("WARNING TIMEOUT quiesce test callback hold exceeded 5s");
        }
    }
    unsafe extern "C" fn u(arg: *mut c_void) {
        let probe = unsafe { &*arg.cast::<Probe>() };
        let _ = probe.events.send('U');
    }
    fn receive<T>(receiver: &Receiver<T>) -> T {
        deadline::testkit::recv(
            receiver,
            "quiesce test event",
            Duration::from_secs(5),
            "quiesce test",
        )
    }
    fn ack() -> (UpdateAck, Receiver<Option<i32>>) {
        let (send, receive) = mpsc::channel();
        (
            UpdateAck::Test(Box::new(move |result| {
                let _ = send.send(result);
            })),
            receive,
        )
    }
    fn register(
        registry: &Arc<QuiesceWatchers>,
        hold: Option<Receiver<()>>,
    ) -> (u64, *const Probe, Receiver<char>) {
        let (send, receive) = mpsc::channel();
        // Deliberately retain this reference on assertion failure. An external
        // test failure cannot prove retirement of the C callback argument.
        let probe = Arc::into_raw(Arc::new(Probe {
            events: send,
            hold: Mutex::new(hold),
        }));
        let handle = registry
            .register(Some(q), Some(u), probe.cast_mut().cast(), |_| {})
            .unwrap();
        (handle, probe, receive)
    }
    fn free(registry: &QuiesceWatchers, handle: u64, probe: *const Probe) {
        assert_eq!(registry.unregister(handle), 0);
        unsafe { drop(Arc::from_raw(probe)) };
    }
    fn wait_state(registry: &QuiesceWatchers, predicate: impl Fn(&State) -> bool) {
        let mut state = registry.state.lock().unwrap_or_else(|p| p.into_inner());
        let deadline = Instant::now() + Duration::from_secs(5);
        while !predicate(&state) {
            let now = Instant::now();
            if now >= deadline {
                deadline::testkit::timeout(
                    "quiesce test state transition",
                    Duration::from_secs(5),
                    "missing transition",
                );
            }
            let (next, _) = registry
                .changed
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|p| p.into_inner());
            state = next;
        }
    }

    #[test]
    fn handles_start_at_zero_per_image_and_are_never_reused() {
        let registry = QuiesceWatchers::new(109);
        let (first, first_probe, _events) = register(&registry, None);
        assert_eq!(first, 0, "stock librbd starts the per-image counter at 0");
        free(&registry, first, first_probe);
        let (second, second_probe, _events) = register(&registry, None);
        assert_eq!(second, 1);
        assert_eq!(registry.unregister(3), -libc::ENOENT);
        free(&registry, second, second_probe);
        assert_eq!(registry.close(), 0);
    }

    #[test]
    fn pending_duplicate_replaces_ack_and_close_keeps_completion_address_valid() {
        let registry = QuiesceWatchers::new(101);
        let image = Arc::as_ptr(&registry) as usize;
        registry.bind_image(image);
        let (handle, probe, events) = register(&registry, None);
        let (first, old) = ack();
        registry.quiesce(ID, first);
        assert_eq!(receive(&events), 'Q');
        let (duplicate, final_reply) = ack();
        registry.quiesce(ID, duplicate);
        assert_eq!(receive(&old), None);
        assert!(events.try_recv().is_err());
        let closing = Arc::clone(&registry);
        let close = std::thread::spawn(move || closing.close());
        wait_state(&registry, |state| state.closing);
        QuiesceWatchers::complete_image(image + 1, handle, 0);
        assert!(final_reply.try_recv().is_err());
        QuiesceWatchers::complete_image(image, handle, 0);
        assert_eq!(receive(&final_reply), Some(0));
        assert_eq!(receive(&events), 'U');
        assert_eq!(close.join().unwrap(), 0);
        assert!(!images().lock().unwrap().contains_key(&image));
        // Close drained invocations before clearing the remaining registration.
        unsafe { drop(Arc::from_raw(probe)) };
    }

    #[test]
    fn completions_are_per_callback_and_queued_cycles_use_full_request_identity() {
        let registry = QuiesceWatchers::new(102);
        let (one, probe1, events1) = register(&registry, None);
        let (two, probe2, events2) = register(&registry, None);
        let (first, reply1) = ack();
        registry.quiesce(ID, first);
        assert_eq!(receive(&events1), 'Q');
        assert_eq!(receive(&events2), 'Q');
        let next_id = AsyncRequestId {
            client: rustyrbd::LockClientId {
                watch_cookie: 23,
                ..ID.client
            },
            ..ID
        };
        let (next, reply2) = ack();
        registry.quiesce(next_id, next);
        registry.unquiesce(ID); // pending request: no early release
        registry.complete(u64::MAX, 0);
        registry.complete(one, -libc::EIO);
        registry.complete(one, 0); // cannot complete the second subscriber
        assert!(reply1.try_recv().is_err());
        registry.complete(two, 0);
        assert_eq!(receive(&reply1), Some(-libc::EIO));
        assert!(events1.try_recv().is_err());
        assert!(events2.try_recv().is_err());
        registry.unquiesce(ID);
        // Failed subscriber is skipped for U; queued cycle starts afterwards.
        assert_eq!(receive(&events2), 'U');
        assert_eq!(receive(&events1), 'Q');
        assert_eq!(receive(&events2), 'Q');
        registry.complete(one, 0);
        registry.complete(two, 0);
        assert_eq!(receive(&reply2), Some(0));
        let (cached, cached_reply) = ack();
        registry.quiesce(ID, cached);
        assert_eq!(receive(&cached_reply), Some(-libc::EIO));
        registry.unquiesce(ID); // cached old ID must not release the new cycle
        assert_eq!(
            registry.state.lock().unwrap().active.as_ref().unwrap().id,
            next_id
        );
        registry.unquiesce(next_id);
        assert_eq!(receive(&events1), 'U');
        assert_eq!(receive(&events2), 'U');
        free(&registry, one, probe1);
        free(&registry, two, probe2);
        assert_eq!(registry.close(), 0);
    }

    #[test]
    fn unwatch_waits_for_accepted_invocation_and_removed_callback_can_complete() {
        let registry = QuiesceWatchers::new(103);
        let (release, hold) = mpsc::channel();
        let (handle, probe, events) = register(&registry, Some(hold));
        let (request, reply) = ack();
        registry.quiesce(ID, request);
        assert_eq!(receive(&events), 'Q');
        let removing = Arc::clone(&registry);
        let (removed, done) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let _ = removed.send(removing.unregister(handle));
        });
        wait_state(&registry, |state| !state.entries.contains_key(&handle));
        assert!(done.try_recv().is_err());
        release.send(()).unwrap();
        assert_eq!(receive(&done), 0);
        worker.join().unwrap();
        // Argument can now be released even though application completion is
        // outstanding: this removed entry is absent from future U dispatch.
        unsafe { drop(Arc::from_raw(probe)) };
        registry.complete(handle, 0);
        assert_eq!(receive(&reply), Some(0));
        registry.unquiesce(ID);
        assert_eq!(registry.close(), 0);
        assert!(events.try_recv().is_err());
    }

    #[test]
    fn expiry_releases_once_and_completed_duplicate_does_not_restart_timer() {
        let registry = QuiesceWatchers::new(104);
        let (handle, probe, events) = register(&registry, None);
        let (request, reply) = ack();
        registry.quiesce(ID, request);
        assert_eq!(receive(&events), 'Q');
        registry.complete(handle, 0);
        assert_eq!(receive(&reply), Some(0));
        {
            let mut state = registry.state.lock().unwrap();
            state.active.as_mut().unwrap().deadline = Some(Instant::now());
            registry.changed.notify_all();
        }
        assert_eq!(receive(&events), 'U');
        wait_state(&registry, |state| !state.running);
        let (duplicate, result) = ack();
        registry.quiesce(ID, duplicate);
        assert_eq!(receive(&result), Some(0));
        assert!(registry.state.lock().unwrap().active.is_none());
        assert!(events.try_recv().is_err());
        free(&registry, handle, probe);
        assert_eq!(registry.close(), 0);
    }

    #[test]
    fn watcher_registered_during_quiesce_does_not_receive_unquiesce() {
        let registry = QuiesceWatchers::new(108);
        let (first, first_probe, first_events) = register(&registry, None);
        let (request, reply) = ack();
        registry.quiesce(ID, request);
        assert_eq!(receive(&first_events), 'Q');
        registry.complete(first, 0);
        assert_eq!(receive(&reply), Some(0));

        let (late, late_probe, late_events) = register(&registry, None);
        registry.unquiesce(ID);
        assert_eq!(receive(&first_events), 'U');
        wait_state(&registry, |state| !state.running);
        assert!(late_events.try_recv().is_err());

        free(&registry, first, first_probe);
        free(&registry, late, late_probe);
        assert_eq!(registry.close(), 0);
    }

    #[test]
    fn empty_callbacks_and_no_subscribers_are_successful_without_application_completion() {
        let registry = QuiesceWatchers::new(105);
        let (request, reply) = ack();
        registry.quiesce(ID, request);
        assert_eq!(receive(&reply), Some(0));
        registry.unquiesce(ID);
        wait_state(&registry, |state| !state.running);
        let handle = registry
            .register(None, None, std::ptr::null_mut(), |_| {})
            .unwrap();
        let (request, reply) = ack();
        registry.quiesce(AsyncRequestId { sequence: 34, ..ID }, request);
        assert_eq!(receive(&reply), Some(0));
        assert_eq!(registry.unregister(handle), 0);
        assert_eq!(registry.unregister(handle), -libc::ENOENT);
        assert_eq!(registry.close(), 0);
    }

    #[test]
    fn first_callback_can_complete_immediately_after_atomic_token_publication() {
        struct Immediate {
            image: usize,
            token: AtomicU64,
            called: Sender<u64>,
        }
        unsafe extern "C" fn complete_immediately(arg: *mut c_void) {
            let probe = unsafe { &*arg.cast::<Immediate>() };
            let token = probe.token.load(Ordering::Acquire);
            QuiesceWatchers::complete_image(probe.image, token, 0);
            let _ = probe.called.send(token);
        }
        let registry = QuiesceWatchers::new(106);
        let image = Arc::as_ptr(&registry) as usize;
        registry.bind_image(image);
        let (called, events) = mpsc::channel();
        let probe = Arc::new(Immediate {
            image,
            token: AtomicU64::new(0),
            called,
        });
        let retained = Arc::into_raw(Arc::clone(&probe));
        let registering = Arc::clone(&registry);
        let registration_probe = Arc::clone(&probe);
        let (publishing, published) = mpsc::channel();
        let (release, continuation) = mpsc::channel();
        let registration = std::thread::spawn(move || {
            registering.register(
                Some(complete_immediately),
                None,
                Arc::as_ptr(&registration_probe).cast_mut().cast(),
                |token| {
                    publishing.send(()).unwrap();
                    receive(&continuation);
                    registration_probe.token.store(token, Ordering::Release);
                },
            )
        });
        receive(&published);
        assert!(matches!(
            registry.state.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        ));
        let requesting = Arc::clone(&registry);
        let (request, result) = ack();
        let notify = std::thread::spawn(move || requesting.quiesce(ID, request));
        release.send(()).unwrap();
        let handle = registration.join().unwrap().unwrap();
        notify.join().unwrap();
        assert_eq!(receive(&events), handle);
        assert_eq!(receive(&result), Some(0));
        registry.unquiesce(ID);
        assert_eq!(registry.unregister(handle), 0);
        assert_eq!(registry.close(), 0);
        unsafe { drop(Arc::from_raw(retained)) };
    }

    #[test]
    fn committed_image_close_blocks_quiesce_before_transport_registry_close() {
        let updates = super::super::ImageUpdates::new(107).unwrap();
        let registry = updates.quiesce_watchers();
        let handle = registry
            .register(None, None, std::ptr::null_mut(), |_| {})
            .unwrap();
        updates.bind_close_check(Arc::new(|| true)).unwrap();
        let (request, reply) = ack();
        updates.quiesce(ID, request);
        // This must be an EMPTY ACK, not final quiesce success. The transport
        // and application registry are deliberately still otherwise open.
        assert_eq!(receive(&reply), None);
        {
            let state = registry.state.lock().unwrap();
            assert!(!state.closing);
            assert!(!state.running);
            assert!(state.active.is_none());
            assert!(state.pending.is_empty());
            assert!(state.completed.is_empty());
        }
        assert_eq!(registry.unregister(handle), 0);
        assert_eq!(updates.close(), 0);
    }
}
