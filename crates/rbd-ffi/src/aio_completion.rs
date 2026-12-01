// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Opaque C completion for the experimental asynchronous image boundary.

use std::{
    cell::RefCell,
    collections::{BTreeMap, HashMap, VecDeque},
    ffi::{CStr, c_char, c_int, c_void},
    sync::{
        Arc, Condvar, Mutex, MutexGuard, OnceLock,
        atomic::{AtomicPtr, Ordering},
    },
    thread::{self, JoinHandle},
};

use crate::image_api::CallbackPin;
use crate::rados_context::RadosContextPair;

// Each transfer is exclusive: no caller or worker touches the moved C ioctx
// or image concurrently. The pinned original and own librados pairs passed
// the cross-thread open/close gate; no thread-local librados state is borrowed.
struct OpenContexts(RadosContextPair);
// SAFETY: the owned pair is moved once; its private C ioctxs are not shared.
unsafe impl Send for OpenContexts {}

impl OpenContexts {
    fn into_pair(self) -> RadosContextPair {
        self.0
    }
}

struct ClosingImage(*mut crate::image_api::ImageHandle);
// SAFETY: after accepted close the caller gives up this image; a failed
// worker spawn never dereferences or destroys it.
unsafe impl Send for ClosingImage {}

struct OpenOutput(*mut *mut c_void);
// SAFETY: the caller keeps this slot writable until completion; only the open
// worker and the delivering failure path write it, both as the completion
// fires (spec section 4).
unsafe impl Send for OpenOutput {}

impl OpenOutput {
    unsafe fn publish(self, image: Box<crate::image_api::ImageHandle>) {
        unsafe { self.0.write(Box::into_raw(image).cast()) };
    }

    /// The failed open's completion writes null: the slot is untouched
    /// between the call and the completion (spec section 4).
    unsafe fn publish_failure(self) {
        unsafe { self.0.write(std::ptr::null_mut()) };
    }
}

impl ClosingImage {
    unsafe fn close(self) -> c_int {
        unsafe { crate::image_api::rbd_close(self.0.cast()) }
    }
}

type CallbackFn = unsafe extern "C" fn(*mut c_void, *mut c_void);
type Callback = Option<CallbackFn>;

/// Per-image accepted-callback set used by asynchronous close fences.
///
/// A callback is reserved before its operation is admitted. Close captures a
/// fence under the same lock, so every callback accepted before close is
/// ordered before the close completion. The callback that submits close may
/// exempt itself to avoid waiting for its own return.
#[derive(Default)]
struct ImageCallbackState {
    next_sequence: u64,
    active: BTreeMap<u64, ()>,
    /// Close completions waiting for their callback prefix. No thread blocks
    /// on a prefix: the callback that settles it queues the completion on the
    /// local-result dispatcher.
    after_prefix: Vec<PrefixJob>,
}

/// A close completion published once every callback before `fence`, except
/// the closing callback stack `skip`, has returned.
struct PrefixJob {
    fence: u64,
    skip: Vec<u64>,
    job: Box<dyn FnOnce() + Send>,
}

/// One callback accepted for an image.
///
/// The sequence is the callback's position for close fences (`active`); the
/// executor runs callbacks in completion order, not in sequence order.
#[derive(Clone)]
struct ImageCallbackReservation {
    image: usize,
    sequence: u64,
    tracker: Arc<ImageCallbackTracker>,
}

#[derive(Clone, Copy, Debug)]
struct CurrentImageCallback {
    image: usize,
    sequence: u64,
}

thread_local! {
    static CURRENT_IMAGE_CALLBACKS: RefCell<Vec<CurrentImageCallback>> =
        const { RefCell::new(Vec::new()) };
}

struct CurrentImageCallbackGuard;

impl CurrentImageCallbackGuard {
    fn enter(callback: CurrentImageCallback) -> Self {
        CURRENT_IMAGE_CALLBACKS.with(|callbacks| {
            callbacks.borrow_mut().push(callback);
        });
        Self
    }
}

impl Drop for CurrentImageCallbackGuard {
    fn drop(&mut self) {
        CURRENT_IMAGE_CALLBACKS.with(|callbacks| {
            let popped = callbacks.borrow_mut().pop();
            debug_assert!(popped.is_some());
        });
    }
}

fn current_image_callback(image: usize) -> Option<u64> {
    CURRENT_IMAGE_CALLBACKS.with(|callbacks| {
        callbacks
            .borrow()
            .iter()
            .rev()
            .find(|callback| callback.image == image)
            .map(|callback| callback.sequence)
    })
}

/// Whether this thread runs a callback of `image` right now.
#[cfg(feature = "experimental-write")]
pub(crate) fn in_image_callback(image: usize) -> bool {
    current_image_callback(image).is_some()
}

fn current_image_callback_stack(image: usize) -> Vec<u64> {
    CURRENT_IMAGE_CALLBACKS.with(|callbacks| {
        callbacks
            .borrow()
            .iter()
            .filter(|callback| callback.image == image)
            .map(|callback| callback.sequence)
            .collect()
    })
}

/// A callback queued on one image's serialized executor.
struct ImageCallbackTask {
    completion: Arc<Completion>,
    callback: CallbackFn,
    arg: usize,
    reservation: ImageCallbackReservation,
    pin: Option<CallbackPin>,
}

impl ImageCallbackTask {
    fn run(self) {
        let _current = CurrentImageCallbackGuard::enter(CurrentImageCallback {
            image: self.reservation.image,
            sequence: self.reservation.sequence,
        });
        unsafe {
            (self.callback)(
                self.completion.public.load(Ordering::Relaxed),
                self.arg as *mut c_void,
            )
        };
        drop(_current);

        self.completion.mark_done();
        self.reservation.tracker.complete(self.reservation.sequence);

        // The reservation has served its purpose once the callback returned.
        // Dropping it lets the per-image executor and registry entry retire.
        {
            let mut state = self.completion.lock();
            if state
                .image_callback
                .as_ref()
                .is_some_and(|reservation| reservation.sequence == self.reservation.sequence)
            {
                state.image_callback = None;
            }
        }
        if let Some(pin) = self.pin {
            pin.release();
        }
    }
}

#[derive(Default)]
struct ImageCallbackExecutorState {
    pending: VecDeque<ImageCallbackTask>,
    worker_running: bool,
    /// User callbacks running now on this image (inline delivery or worker).
    /// One at a time per image: the worker waits while this is non-zero.
    active: usize,
    shutdown: bool,
}

/// One image's callback strand.
///
/// The strand executes one callback at a time, in completion order: a
/// finished operation never waits for the callback of an earlier-submitted
/// operation that is still in flight (adr 0629 am. 2). A dedicated worker
/// is used when possible; if thread creation fails, the submitting thread
/// runs the same queue inline. The executor has no user callback permanently
/// attached to it: its owner shuts it down and joins its worker after the
/// last reservation is released.
struct ImageCallbackExecutor {
    state: Mutex<ImageCallbackExecutorState>,
    changed: Condvar,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl ImageCallbackExecutor {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(ImageCallbackExecutorState::default()),
            changed: Condvar::new(),
            worker: Mutex::new(None),
        })
    }

    fn lock(&self) -> MutexGuard<'_, ImageCallbackExecutorState> {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// Deliver one task: on the completing thread while no callback of this
    /// image runs, else through the strand worker (adr 0629 am. 2).
    fn deliver(self: &Arc<Self>, task: ImageCallbackTask) {
        let start_worker = {
            let mut state = self.lock();
            assert!(
                !state.shutdown,
                "image callback executor received work after shutdown"
            );
            if state.active == 0 && state.pending.is_empty() && in_callback_domain() {
                state.active = 1;
                drop(state);
                task.run();
                let mut state = self.lock();
                state.active = 0;
                self.changed.notify_all();
                // A delivery during the inline callback may have failed to
                // start a worker. Its inline fallback cannot run while this
                // callback is active; take over that queue now.
                let drain = !state.worker_running && !state.pending.is_empty();
                if drain {
                    state.worker_running = true;
                }
                drop(state);
                if drain {
                    self.run_inline();
                }
                return;
            }
            state.pending.push_back(task);
            self.changed.notify_all();
            !std::mem::replace(&mut state.worker_running, true)
        };
        crate::aio_dispatch::completed();
        if !start_worker {
            return;
        }

        let executor = Arc::clone(self);
        match Self::spawn_worker(executor) {
            Ok(worker) => self.install_worker(worker),
            Err(_) => self.run_inline(),
        }
    }

    fn spawn_worker(executor: Arc<Self>) -> std::io::Result<JoinHandle<()>> {
        #[cfg(test)]
        if TEST_WORKER_SPAWN_FAILURE.with(std::cell::Cell::get) {
            return Err(std::io::Error::other(
                "injected callback worker spawn failure",
            ));
        }
        thread::Builder::new()
            .name("rustyrbd-aio-callback".into())
            .spawn(move || executor.run_worker())
    }

    fn install_worker(&self, worker: JoinHandle<()>) {
        let mut slot = self
            .worker
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let previous = slot.replace(worker);
        drop(previous);
    }

    fn run_worker(&self) {
        loop {
            let task = {
                let mut state = self.lock();
                loop {
                    // A callback delivered inline on the completing thread owns
                    // the image until it returns.
                    if state.active == 0
                        && let Some(task) = state.pending.pop_front()
                    {
                        state.active = 1;
                        break task;
                    }
                    if state.active == 0 && state.shutdown {
                        state.worker_running = false;
                        return;
                    }
                    state = self
                        .changed
                        .wait(state)
                        .unwrap_or_else(|poison| poison.into_inner());
                }
            };
            task.run();
            let mut state = self.lock();
            state.active = 0;
            self.changed.notify_all();
        }
    }

    /// A callback waiting for another callback on its own strand runs the
    /// queued callbacks itself until `settled` holds: the worker cannot
    /// advance until the waiting callback returns. Only the strand's runner
    /// executes its callbacks, so `settled` changes by a callback run here,
    /// or by a cancelled reservation, which wakes this wait.
    fn run_until(&self, settled: impl Fn() -> bool) {
        loop {
            let task = {
                let mut state = self.lock();
                if settled() {
                    return;
                }
                // This thread already runs a callback (the waiter), so a
                // queued callback runs nested here, keeping one callback at a
                // time per image. Nothing queued: the awaited completion may
                // still sit in the provider's domain queue, which the caller
                // drains (or waits on) outside this lock.
                state.pending.pop_front()
            };
            if let Some(task) = task {
                task.run();
                continue;
            }
            // Nothing queued on this image: the awaited completion's provider
            // callback is still in the provider's own domain queue because a
            // callback of this image is running on that thread. Run it there.
            if let Some(op) = provider_callback_op() {
                let ran = unsafe { op(2, std::ptr::null_mut()) };
                if ran > 0 {
                    continue;
                }
                if ran == 0 && settled() {
                    return;
                }
            }
            if crate::aio_dispatch::is_current() {
                crate::aio_dispatch::wait_if_current(|| {
                    settled() || !self.lock().pending.is_empty()
                });
                continue;
            }
            let mut state = self.lock();
            if settled() {
                return;
            }
            // A delivery may have queued its task between the unlock above
            // and this lock: re-check under the lock before waiting, so the
            // preceding notify cannot be lost.
            if !state.pending.is_empty() {
                drop(state);
                continue;
            }
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(|poison| poison.into_inner());
            drop(state);
        }
    }

    fn run_inline(&self) {
        loop {
            let task = {
                let mut state = self.lock();
                if state.active > 0 {
                    state.worker_running = false;
                    self.changed.notify_all();
                    return;
                }
                match state.pending.pop_front() {
                    Some(task) => {
                        state.active = 1;
                        task
                    }
                    None => {
                        state.worker_running = false;
                        self.changed.notify_all();
                        return;
                    }
                }
            };
            task.run();
            let mut state = self.lock();
            state.active = 0;
            self.changed.notify_all();
        }
    }

    /// Wake a `run_until` whose condition changed outside the strand.
    fn wake(&self) {
        {
            let _state = self.lock();
            self.changed.notify_all();
        }
        crate::aio_dispatch::completed();
    }

    fn shutdown(&self) {
        {
            let mut state = self.lock();
            state.shutdown = true;
            self.changed.notify_all();
        }
        let worker = self
            .worker
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .take();
        if let Some(worker) = worker {
            // The executor can retire on its callback thread. Joining that
            // thread would deadlock, so only an external owner joins it.
            if worker.thread().id() != thread::current().id() {
                let _ = worker.join();
            }
        }
    }
}

struct ImageCallbackTracker {
    state: Mutex<ImageCallbackState>,
    executor: Arc<ImageCallbackExecutor>,
    image: usize,
}

impl ImageCallbackTracker {
    fn lock(&self) -> MutexGuard<'_, ImageCallbackState> {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn reserve(&self) -> Result<u64, c_int> {
        let mut state = self.lock();
        let sequence = state.next_sequence;
        state.next_sequence = state.next_sequence.checked_add(1).ok_or(-libc::EOVERFLOW)?;
        state.active.insert(sequence, ());
        Ok(sequence)
    }

    fn cancel(&self, sequence: u64) {
        self.retire(sequence);
        self.executor.wake();
    }

    fn complete(&self, sequence: u64) {
        self.retire(sequence);
        // A callback waiting on the local-result dispatcher for this prefix.
        crate::aio_dispatch::completed();
    }

    /// Remove a returned or cancelled callback and queue every close
    /// completion whose prefix it settled.
    fn retire(&self, sequence: u64) {
        let ready = {
            let mut state = self.lock();
            state.active.remove(&sequence);
            if state.after_prefix.is_empty() {
                return;
            }
            let (ready, waiting) = std::mem::take(&mut state.after_prefix)
                .into_iter()
                .partition::<Vec<_>, _>(|job| Self::prefix_settled(&state, job.fence, &job.skip));
            state.after_prefix = waiting;
            ready
        };
        for prefix in ready {
            crate::aio_dispatch::submit(prefix.job);
        }
    }

    /// Mark the image closing and reserve the close callback atomically.
    ///
    /// With a callback, the fence is the close callback's own sequence. All
    /// callbacks accepted before close have smaller sequences. The close
    /// callback itself is outside the fence and therefore cannot wait for its
    /// own reservation.
    fn close_fence(
        &self,
        mark_closing: impl FnOnce() -> Result<(), c_int>,
        reserve_callback: bool,
    ) -> Result<(u64, Option<u64>), c_int> {
        let mut state = self.lock();
        if reserve_callback {
            state.next_sequence.checked_add(1).ok_or(-libc::EOVERFLOW)?;
        }
        mark_closing()?;
        let fence = state.next_sequence;
        let close_sequence = if reserve_callback {
            state.next_sequence = state.next_sequence.checked_add(1).ok_or(-libc::EOVERFLOW)?;
            state.active.insert(fence, ());
            Some(fence)
        } else {
            None
        };
        Ok((fence, close_sequence))
    }

    /// Whether every callback accepted before `fence`, except `skip`, returned.
    fn prefix_settled(state: &ImageCallbackState, fence: u64, skip: &[u64]) -> bool {
        !state
            .active
            .range(..fence)
            .any(|(sequence, _)| !skip.contains(sequence))
    }

    /// Queue `job` on the local-result dispatcher once the prefix before
    /// `fence`, except `skip`, has settled; at once if it already has.
    fn after_prefix(&self, fence: u64, skip: Vec<u64>, job: Box<dyn FnOnce() + Send>) {
        let mut state = self.lock();
        if !Self::prefix_settled(&state, fence, &skip) {
            state.after_prefix.push(PrefixJob { fence, skip, job });
            return;
        }
        drop(state);
        crate::aio_dispatch::submit(job);
    }
}

impl Drop for ImageCallbackTracker {
    fn drop(&mut self) {
        self.executor.shutdown();
    }
}

/// Private provider extension of our librados: `op` 1 tells whether this
/// thread runs a callback of its own domain, `op` 2 drains that domain. A
/// foreign librados does not export it and the image keeps strand delivery.
pub(crate) type CallbackOp = unsafe extern "C" fn(u32, *mut std::ffi::c_void) -> c_int;

static CALLBACK_OP: OnceLock<Option<CallbackOp>> = OnceLock::new();

pub(crate) fn set_callback_op(op: Option<CallbackOp>) {
    let _ = CALLBACK_OP.set(op);
}

fn provider_callback_op() -> Option<CallbackOp> {
    #[cfg(test)]
    if let Some(op) = TEST_CALLBACK_OP.with(std::cell::Cell::get) {
        return Some(op);
    }
    CALLBACK_OP.get().copied().flatten()
}

/// Whether the calling thread is a provider callback-domain thread: the only
/// place where an image callback may run inline, because submission paths
/// hold image locks there (spec ffi-async-completion).
fn in_callback_domain() -> bool {
    #[cfg(test)]
    if TEST_INLINE.with(std::cell::Cell::get) {
        return true;
    }
    provider_callback_op().is_some_and(|op| unsafe { op(1, std::ptr::null_mut()) } != 0)
}

// Test overrides: pretend this thread delivers provider callbacks.
#[cfg(test)]
thread_local! {
    static TEST_INLINE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static TEST_CALLBACK_OP: std::cell::Cell<Option<CallbackOp>> = const { std::cell::Cell::new(None) };
    static TEST_WORKER_SPAWN_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Callback strands of open images, keyed by the public image pointer.
///
/// The registry owns each strand from the image's first callback until the
/// image handle is dropped ([`retire_image_callbacks`]), so its worker thread
/// serves every operation of the open image instead of being created and
/// retired whenever no callback is pending. Callbacks still queued at
/// retirement keep the strand alive through their reservations.
static IMAGE_CALLBACK_TRACKERS: OnceLock<Mutex<HashMap<usize, Arc<ImageCallbackTracker>>>> =
    OnceLock::new();

fn image_callback_trackers() -> MutexGuard<'static, HashMap<usize, Arc<ImageCallbackTracker>>> {
    IMAGE_CALLBACK_TRACKERS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
}

fn tracker_for_image(image: usize) -> Arc<ImageCallbackTracker> {
    Arc::clone(image_callback_trackers().entry(image).or_insert_with(|| {
        Arc::new(ImageCallbackTracker {
            state: Mutex::new(ImageCallbackState::default()),
            executor: ImageCallbackExecutor::new(),
            image,
        })
    }))
}

/// Release the registry's ownership of an image's callback strand when the
/// image handle is dropped. The strand retires once its last queued callback
/// returned; its worker is joined unless the strand retires on that worker.
pub(crate) fn retire_image_callbacks(image: usize) {
    let retired = image_callback_trackers().remove(&image);
    // Dropping the last owner joins the worker: never under the registry lock.
    drop(retired);
}

/// The callback strand of one open image, resolved once from the registry and
/// then held by the image handle (the registry stays the owner for close).
#[derive(Default)]
pub(crate) struct ImageStrand(OnceLock<Arc<ImageCallbackTracker>>);

impl std::fmt::Debug for ImageStrand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImageStrand")
            .field("resolved", &self.0.get().is_some())
            .finish()
    }
}

impl ImageStrand {
    fn tracker(&self, image: usize) -> &Arc<ImageCallbackTracker> {
        self.0.get_or_init(|| tracker_for_image(image))
    }
}

/// The pre-callback finisher (spec section 7): runs under the state lock after
/// the core result and before the user callback or any waiter observes it, and
/// may adjust the result. Set once by the C++ adapters before they submit (aio
/// reads fill the output list, aio writes release their retained buffer
/// references). Always `None` in C-only builds.
type Finisher = Box<dyn FnOnce(&mut isize) + Send>;

struct State {
    claimed: bool,
    done: bool,
    result: isize,
    image_callback: Option<ImageCallbackReservation>,
    close_prefix: Option<(Arc<ImageCallbackTracker>, u64)>,
    events: Option<Arc<crate::image_api::quiesce::ImageEvents>>,
    /// Threads blocked in `rbd_aio_wait_for_complete`: a completion without
    /// one skips the condvar wake (a syscall, per completion otherwise).
    waiters: usize,
    /// Pre-callback finisher (see [Finisher]).
    finisher: Option<Finisher>,
}

/// The shared completion object behind every C and C++ handle (spec
/// section 7).
///
/// `#[repr(C)]` with `self_ptr` first: the first word of a C handle points
/// at the completion itself, and the first word of a C++ wrapper points at
/// this object, so every entry point resolves `comp = *(handle)` with one
/// load. `public` is the handle handed to callbacks and returned by
/// `rbd_poll_io_events`: the C handle for a C completion, the wrapper for a
/// C++ one.
#[repr(C)]
pub(crate) struct Completion {
    self_ptr: *const Completion,
    public: AtomicPtr<c_void>,
    state: Mutex<State>,
    changed: Condvar,
    callback: Callback,
    arg: usize,
}

// SAFETY: `self_ptr` is set once inside `Arc::new_cyclic` and only ever read
// afterwards; `public` is atomic; every other field is Send + Sync.
unsafe impl Send for Completion {}
unsafe impl Sync for Completion {}

/// Resolve the completion a public handle points at (spec section 7). A null
/// handle, and a C++ wrapper whose `pc` is null (failed initialization), give
/// null.
unsafe fn resolve(handle: *const c_void) -> *const Completion {
    if handle.is_null() {
        std::ptr::null()
    } else {
        unsafe { *(handle.cast::<*const Completion>()) }
    }
}

/// Allocate one pending completion. `public` is the handle passed to
/// callbacks and returned by `rbd_poll_io_events`: pass null for a C handle
/// (the completion's own pointer) or the C++ wrapper pointer.
///
/// The self pointer is filled by `Arc::new_cyclic` from the still-unique weak
/// pointer, so no field of the published `Arc` is ever written through a
/// shared reference.
pub(crate) fn allocate_completion(
    arg: usize,
    callback: Callback,
    public: *mut c_void,
) -> Arc<Completion> {
    Arc::new_cyclic(|weak| Completion {
        self_ptr: weak.as_ptr(),
        // `Weak::as_ptr` is the completion's own address (the value of
        // `Arc::as_ptr` for the returned handle).
        public: AtomicPtr::new(if public.is_null() {
            weak.as_ptr().cast_mut().cast()
        } else {
            public
        }),
        state: Mutex::new(State {
            claimed: false,
            done: false,
            result: 0,
            image_callback: None,
            close_prefix: None,
            events: None,
            waiters: 0,
            finisher: None,
        }),
        changed: Condvar::new(),
        callback,
        arg,
    })
}

/// Submit an operation whose completion carries a pre-callback finisher
/// (spec section 7): the finisher (retained buffer references, output fill,
/// mismatch offset) is installed before `submit` runs, so it is in place
/// before the operation can complete. When `submit` refuses synchronously
/// (negative status, the completion was not taken) the finisher is removed
/// again, so a reused completion never runs it against the caller's freed
/// buffers. A null or invalid handle, or a completion that already carries a
/// finisher (still in flight), is -EINVAL and `submit` does not run.
///
/// # Safety
/// `handle` is a live completion of this library, or null.
#[cfg(feature = "librbd-cxx")]
pub(crate) unsafe fn submit_with_finisher(
    handle: *mut c_void,
    finisher: Finisher,
    submit: impl FnOnce() -> c_int,
) -> c_int {
    let completion = unsafe { resolve(handle) };
    if completion.is_null() {
        return -libc::EINVAL;
    }
    let completion = unsafe { &*completion };
    {
        let mut state = completion.lock();
        if state.finisher.is_some() {
            return -libc::EINVAL;
        }
        state.finisher = Some(finisher);
    }
    let status = submit();
    if status < 0 {
        let refused = completion.lock().finisher.take();
        drop(refused);
    }
    status
}

impl Completion {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// The public handle passed to callbacks and returned by
    /// `rbd_poll_io_events` (spec section 7).
    pub(crate) fn public_handle(&self) -> *mut c_void {
        self.public.load(Ordering::Relaxed)
    }

    fn has_callback(&self) -> bool {
        self.callback.is_some()
    }

    /// Reserve this completion's user callback on the image callback strand.
    /// The reservation happens before the image operation is admitted, so a
    /// close that races admission either includes the callback or rejects the
    /// operation before it can start.
    fn bind_image_callback(&self, image: *mut c_void) -> Result<(), c_int> {
        self.bind_strand(image, || tracker_for_image(image as usize))
    }

    /// [`Self::bind_image_callback`] with the caller's way to the image's
    /// strand, resolved only when a callback is reserved.
    fn bind_strand(
        &self,
        image: *mut c_void,
        tracker: impl FnOnce() -> Arc<ImageCallbackTracker>,
    ) -> Result<(), c_int> {
        if image.is_null() || self.callback.is_none() {
            return Ok(());
        }
        let mut state = self.lock();
        if state.image_callback.is_some() {
            return Err(-libc::EINVAL);
        }
        let tracker = tracker();
        let sequence = tracker.reserve()?;
        state.image_callback = Some(ImageCallbackReservation {
            image: image as usize,
            sequence,
            tracker,
        });
        Ok(())
    }

    fn attach_image_callback(
        &self,
        image: usize,
        tracker: Arc<ImageCallbackTracker>,
        sequence: u64,
    ) -> Result<(), c_int> {
        let mut state = self.lock();
        if state.image_callback.is_some() {
            return Err(-libc::EINVAL);
        }
        state.image_callback = Some(ImageCallbackReservation {
            image,
            sequence,
            tracker,
        });
        Ok(())
    }

    fn mark_done(self: &Arc<Self>) {
        let mut state = self.lock();
        state.done = true;
        let events = state.events.take();
        let prefix = state.close_prefix.take();
        let waiters = state.waiters;
        // Queue and signal only once the result/done state is observable.
        drop(state);
        drop(prefix);
        if let Some(events) = events {
            events.complete(Arc::clone(self));
        }
        if waiters != 0 {
            self.changed.notify_all();
        }
        crate::aio_dispatch::completed();
    }

    pub(crate) fn finish(self: &Arc<Self>, result: isize, pin: Option<CallbackPin>) {
        let (callback, reservation) = {
            let mut state = self.lock();
            state.result = result;
            // The pre-callback finisher (spec section 7) runs after the core
            // result and before the callback or any waiter, and may adjust the
            // result. It never calls back into this completion, so it runs
            // under the state lock.
            if let Some(finisher) = state.finisher.take() {
                finisher(&mut state.result);
            }
            (self.callback, state.image_callback.clone())
        };
        if let Some(callback) = callback {
            if let Some(reservation) = reservation {
                // The operation owns this Arc until the callback returns, even
                // if the callback releases the caller's opaque handle.
                let executor = Arc::clone(&reservation.tracker.executor);
                let task = ImageCallbackTask {
                    completion: Arc::clone(self),
                    callback,
                    arg: self.arg,
                    reservation,
                    pin,
                };
                executor.deliver(task);
                return;
            }

            // Completions that are not associated with an image have no
            // per-image strand and retain their inline delivery behavior.
            unsafe { callback(self.public.load(Ordering::Relaxed), self.arg as *mut c_void) };
            self.mark_done();
            if let Some(pin) = pin {
                pin.release();
            }
            return;
        }
        self.mark_done();
        if let Some(pin) = pin {
            pin.release();
        }
    }
}

pub(crate) struct Ticket {
    pub(crate) completion: Arc<Completion>,
    committed: bool,
}

impl Ticket {
    pub(crate) unsafe fn claim(handle: *mut c_void) -> Result<Self, c_int> {
        if handle.is_null() {
            return Err(-libc::EINVAL);
        }
        let completion = unsafe { resolve(handle) };
        if completion.is_null() {
            // A C++ wrapper whose allocation failed carries no completion.
            return Err(-libc::EINVAL);
        }
        unsafe { Arc::increment_strong_count(completion) };
        let completion = unsafe { Arc::from_raw(completion.cast_mut()) };
        {
            let mut state = completion.lock();
            if state.claimed || state.done {
                return Err(-libc::EINVAL);
            }
            state.claimed = true;
        }
        Ok(Self {
            completion,
            committed: false,
        })
    }

    pub(crate) fn bind_image_events(&self, image: &crate::image_api::ImageHandle) {
        self.completion.lock().events = Some(Arc::clone(&image.event_socket));
    }

    pub(crate) fn commit(mut self) {
        self.committed = true;
    }

    /// Bind the completion's callback to an image's callback strand through the
    /// registry (tests; operations use the handle's cached strand).
    #[cfg(test)]
    pub(crate) fn bind_image_callback(&self, image: *mut c_void) -> Result<(), c_int> {
        self.completion.bind_image_callback(image)
    }

    /// [`Self::bind_image_callback`] for the open image `image`, whose strand
    /// the handle caches: the per-operation path takes no registry lock.
    pub(crate) fn bind_image_strand(
        &self,
        image: *mut c_void,
        strand: &ImageStrand,
    ) -> Result<(), c_int> {
        self.completion
            .bind_strand(image, || Arc::clone(strand.tracker(image as usize)))
    }

    /// Deliver a submission failure through the completion.
    ///
    /// The pinned reference accepts every asynchronous submission and reports
    /// the operation result through the completion. A submission that fails
    /// before any operation worker started still owns its completion, so it
    /// completes it here. Leaving the completion unfinished would hang a
    /// caller that waits for it. A reusable local-result worker delivers the
    /// result off the submitting thread.
    ///
    /// `pin` keeps the image alive until the delivered callback returns. A
    /// close that runs in parallel must not free the image under the callback.
    pub(crate) fn fail(self, status: c_int, pin: Option<CallbackPin>) -> c_int {
        self.fail_after(status, pin, || {})
    }

    /// [`Self::fail`] with a hook that runs on the delivering worker right
    /// before the completion is finished (an open publishes its output slot
    /// there, spec section 4).
    pub(crate) fn fail_after(
        self,
        status: c_int,
        pin: Option<CallbackPin>,
        before: impl FnOnce() + Send + 'static,
    ) -> c_int {
        let completion = Arc::clone(&self.completion);
        crate::aio_dispatch::submit(move || {
            before();
            completion.finish(status as isize, pin);
        });
        self.commit();
        0
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        if !self.committed {
            self.completion.lock().claimed = false;
        }
    }
}

/// Deliver `status` through a caller-owned completion for an operation that
/// was not submitted: the call returns `0` and the completion carries the
/// error (the pinned reference's asynchronous delivery).
///
/// # Safety
/// `handle` is a live, unsubmitted completion of this library, or null.
#[cfg(feature = "librbd-cxx")]
pub(crate) unsafe fn fail_completion(handle: *mut c_void, status: c_int) -> c_int {
    match unsafe { Ticket::claim(handle) } {
        Ok(ticket) => ticket.fail(status, None),
        Err(error) => error,
    }
}

/// Create one pending C completion with a caller-owned release reference.
///
/// # Safety
/// `out` must be writable. `arg` and `callback` must remain valid through
/// callback delivery if the completion is submitted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_create_completion(
    arg: *mut c_void,
    callback: Callback,
    out: *mut *mut c_void,
) -> c_int {
    if out.is_null() {
        return -libc::EINVAL;
    }
    if let Err(error) = crate::aio_dispatch::initialize() {
        return error;
    }
    let completion = allocate_completion(arg as usize, callback, std::ptr::null_mut());
    unsafe { out.write(Arc::into_raw(completion).cast_mut().cast()) };
    0
}

/// Release the caller's completion reference exactly once.
///
/// A C handle is the completion itself; a C++ wrapper's first word points at
/// it, so the resolved completion drops one reference and a wrapper is freed
/// with the global sized `operator delete` (spec section 7).
///
/// # Safety
/// `handle` must be a live completion returned by this library, and this
/// caller reference must not have been released already.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_release(handle: *mut c_void) {
    if handle.is_null() {
        return;
    }
    let completion = unsafe { resolve(handle) };
    if completion.is_null() {
        return;
    }
    unsafe { drop(Arc::from_raw(completion.cast_mut())) };
    // The C++ profile can receive wrappers; a plain C handle equals its
    // resolved completion, so the branch is dead there and the libstdc++
    // link stays out of C-only builds.
    #[cfg(feature = "librbd-cxx")]
    if !std::ptr::eq(handle, completion.cast_mut().cast()) {
        // 8 = sizeof(librbd::RBD::AioCompletion); layout.rs asserts it.
        unsafe { gnucxx::gnu_delete(handle, 8) };
    }
}

/// Return whether the accepted operation and its callback have finished.
///
/// # Safety
/// `handle` must remain live for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_is_complete(handle: *mut c_void) -> c_int {
    let completion = unsafe { resolve(handle) };
    if completion.is_null() {
        return 0;
    }
    i32::from(unsafe { &*completion }.lock().done)
}

/// Block until the accepted operation and its callback have finished.
///
/// # Safety
/// `handle` must remain live for this call. The callback must not wait on
/// its own completion.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_wait_for_complete(handle: *mut c_void) -> c_int {
    let completion = unsafe { resolve(handle) };
    if completion.is_null() {
        return -libc::EINVAL;
    }
    let completion = unsafe { &*completion };
    let mut state = completion.lock();
    // A callback waiting for another callback of its image runs the strand
    // itself (adr 0629). Waiting for an active ancestor cannot be resolved.
    if !state.done
        && let Some(reservation) = state.image_callback.clone()
        && current_image_callback(reservation.image).is_some()
        && !current_image_callback_stack(reservation.image).contains(&reservation.sequence)
    {
        drop(state);
        reservation
            .tracker
            .executor
            .run_until(|| completion.lock().done);
        state = completion.lock();
    }
    if !state.done
        && let Some((tracker, fence)) = state.close_prefix.clone()
        && current_image_callback(tracker.image).is_some()
    {
        drop(state);
        let stack = current_image_callback_stack(tracker.image);
        tracker
            .executor
            .run_until(|| ImageCallbackTracker::prefix_settled(&tracker.lock(), fence, &stack));
        state = completion.lock();
    }
    if !state.done && crate::aio_dispatch::is_current() {
        drop(state);
        crate::aio_dispatch::wait_if_current(|| completion.lock().done);
        state = completion.lock();
    }
    if !state.done {
        state.waiters += 1;
        while !state.done {
            state = completion
                .changed
                .wait(state)
                .unwrap_or_else(|poison| poison.into_inner());
        }
        state.waiters -= 1;
    }
    0
}

/// Return the staged result; callbacks can observe it before the done flag.
///
/// # Safety
/// `handle` must remain live for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_get_return_value(handle: *mut c_void) -> isize {
    let completion = unsafe { resolve(handle) };
    if completion.is_null() {
        return -libc::EINVAL as isize;
    }
    unsafe { &*completion }.lock().result
}

/// Return the unmodified caller argument supplied at creation.
///
/// # Safety
/// `handle` must remain live for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_get_arg(handle: *mut c_void) -> *mut c_void {
    let completion = unsafe { resolve(handle) };
    if completion.is_null() {
        return std::ptr::null_mut();
    }
    unsafe { &*completion }.arg as *mut c_void
}

/// Begin an asynchronous image close and capture its callback-order fence.
///
/// The tracker lock serializes fence capture with callback reservation. The
/// activity is marked closing while that lock is held, so an operation either
/// reserved its callback before the fence or is rejected by the activity.
fn begin_image_close(
    image: *mut c_void,
    activity: &crate::image_api::ImageActivity,
    completion: &Completion,
) -> Result<(Arc<ImageCallbackTracker>, u64, Vec<u64>), c_int> {
    if image.is_null() {
        return Err(-libc::EINVAL);
    }
    let tracker = tracker_for_image(image as usize);
    let reserve_callback = completion.has_callback();
    let (fence, close_sequence) =
        match tracker.close_fence(|| activity.mark_closing(), reserve_callback) {
            Ok(fence) => fence,
            Err(error) => {
                // A rejected close still has a user callback for this image. Bind
                // that failure callback to the same strand before delivering it.
                completion.bind_image_callback(image)?;
                return Err(error);
            }
        };
    if let Some(sequence) = close_sequence
        && let Err(error) =
            completion.attach_image_callback(image as usize, Arc::clone(&tracker), sequence)
    {
        tracker.cancel(sequence);
        activity.cancel_close();
        return Err(error);
    }
    if close_sequence.is_none() {
        completion.lock().close_prefix = Some((Arc::clone(&tracker), fence));
    }
    let self_sequence = current_image_callback_stack(image as usize);
    Ok((tracker, fence, self_sequence))
}

/// Queue the blocking close on a lifecycle worker and preserve the
/// callback-prefix fence.
///
/// The image close itself does not wait for user callbacks. The close
/// completion, however, must not overtake an earlier image callback; a close
/// submitted by that callback exempts its own stack. The fence holds no
/// worker: the callback that settles it queues the completion.
fn start_image_close(
    tracker: Arc<ImageCallbackTracker>,
    fence: u64,
    self_sequence: Vec<u64>,
    completion: Arc<Completion>,
    close: impl FnOnce() -> c_int + Send + 'static,
) -> Result<(), c_int> {
    crate::aio_lifecycle::submit(move || {
        let status = close();
        tracker.after_prefix(
            fence,
            self_sequence,
            Box::new(move || completion.finish(status as isize, None)),
        );
    })
}

/// Consume a read-only image handle and complete its close asynchronously.
///
/// # Safety
/// `image` must be a live image returned by this library and must not be
/// accessed again after a successful submission. `handle` must be a live,
/// unsubmitted completion. The caller retains its release obligation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_close(image: *mut c_void, handle: *mut c_void) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let ticket = match unsafe { Ticket::claim(handle) } {
        Ok(ticket) => ticket,
        Err(error) => return error,
    };
    let image_handle = unsafe { &*image.cast::<crate::image_api::ImageHandle>() };
    let (tracker, fence, self_sequence) =
        match begin_image_close(image, &image_handle.activity, &ticket.completion) {
            Ok(fence) => fence,
            Err(error) => return ticket.fail(error, None),
        };
    // The lifecycle job owns the image only once queued. A refused job
    // drops ClosingImage without consuming the caller's C handle.
    let closing_image = ClosingImage(image.cast());
    let queued = start_image_close(
        tracker,
        fence,
        self_sequence,
        Arc::clone(&ticket.completion),
        move || unsafe { closing_image.close() },
    );
    if let Err(error) = queued {
        // No lifecycle worker exists. Do not close on this thread: the
        // caller may be the callback that submitted close, and an earlier
        // callback can be queued behind it. The failure callback keeps its
        // reserved position on the image strand.
        image_handle.activity.cancel_close();
        return ticket.fail(error, None);
    }
    ticket.commit();
    0
}

unsafe fn open_read_only(
    io: *mut c_void,
    selector: *const c_char,
    image: *mut *mut c_void,
    snap_name: *const c_char,
    handle: *mut c_void,
    by_id: bool,
) -> c_int {
    let ticket = match unsafe { Ticket::claim(handle) } {
        Ok(ticket) => ticket,
        Err(error) => return error,
    };
    if image.is_null() {
        return ticket.fail(-libc::EINVAL, None);
    }
    // The output slot stays untouched until the completion fires: success
    // publishes the handle, failure publishes null (spec section 4).
    let output = OpenOutput(image);
    if io.is_null() || selector.is_null() {
        return ticket.fail_after(-libc::EINVAL, None, move || unsafe {
            output.publish_failure()
        });
    }
    let selector = unsafe { CStr::from_ptr(selector) }.to_bytes().to_vec();
    let snapshot =
        (!snap_name.is_null()).then(|| unsafe { CStr::from_ptr(snap_name) }.to_bytes().to_vec());
    let contexts = match unsafe { RadosContextPair::duplicate_from(io) } {
        Ok(contexts) => contexts,
        Err(error) => {
            let status = crate::image_api::context_errno(error);
            return ticket.fail_after(status, None, move || unsafe { output.publish_failure() });
        }
    };
    // The caller's ioctx is no longer needed after duplication succeeds.
    let contexts = OpenContexts(contexts);
    let retained = Arc::clone(&ticket.completion);
    let queued = crate::aio_lifecycle::submit(move || {
        let status = match crate::image_api::open_read_only_image_with_pair(
            contexts.into_pair(),
            &selector,
            by_id,
            snapshot.as_deref(),
        ) {
            Ok(image_handle) => {
                unsafe { output.publish(image_handle) };
                0
            }
            Err(error) => {
                unsafe { output.publish_failure() };
                error
            }
        };
        // User code never runs on a lifecycle worker.
        crate::aio_dispatch::submit(move || retained.finish(status as isize, None));
    });
    if let Err(error) = queued {
        let output = OpenOutput(image);
        return ticket.fail_after(error, None, move || unsafe { output.publish_failure() });
    }
    ticket.commit();
    0
}

/// Open one image by name in read-only mode on an asynchronous worker.
///
/// # Safety
/// `io` must be a live ioctx from the librados instance of the process
/// through submission. That instance must stay loaded while the image
/// handle lives. `name` and optional `snap_name` must be terminated C
/// strings. `image` must remain writable until completion; successful open
/// gives the caller one image-close obligation. `handle` must be unsubmitted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_open_read_only(
    io: *mut c_void,
    name: *const c_char,
    image: *mut *mut c_void,
    snap_name: *const c_char,
    handle: *mut c_void,
) -> c_int {
    unsafe { open_read_only(io, name, image, snap_name, handle, false) }
}

/// Open one image by ID in read-only mode on an asynchronous worker.
///
/// # Safety
/// Same ownership and lifetime requirements as `rbd_aio_open_read_only`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_open_by_id_read_only(
    io: *mut c_void,
    id: *const c_char,
    image: *mut *mut c_void,
    snap_name: *const c_char,
    handle: *mut c_void,
) -> c_int {
    unsafe { open_read_only(io, id, image, snap_name, handle, true) }
}

#[cfg(feature = "experimental-write")]
unsafe fn open_writable(
    io: *mut c_void,
    selector: *const c_char,
    image: *mut *mut c_void,
    snap_name: *const c_char,
    handle: *mut c_void,
    by_id: bool,
) -> c_int {
    let ticket = match unsafe { Ticket::claim(handle) } {
        Ok(ticket) => ticket,
        Err(status) => return status,
    };
    if image.is_null() {
        return ticket.fail(-libc::EINVAL, None);
    }
    // The output slot stays untouched until the completion fires: success
    // publishes the handle, failure publishes null (spec section 4).
    let output = OpenOutput(image);
    if io.is_null() || selector.is_null() {
        return ticket.fail_after(-libc::EINVAL, None, move || unsafe {
            output.publish_failure()
        });
    }
    let selector = unsafe { CStr::from_ptr(selector) }.to_bytes().to_vec();
    let snapshot =
        (!snap_name.is_null()).then(|| unsafe { CStr::from_ptr(snap_name) }.to_bytes().to_vec());
    let contexts = match unsafe { RadosContextPair::duplicate_from(io) } {
        Ok(contexts) => OpenContexts(contexts),
        Err(error) => {
            let status = crate::image_api::context_errno(error);
            return ticket.fail_after(status, None, move || unsafe { output.publish_failure() });
        }
    };
    let reader = match unsafe { RadosContextPair::duplicate_from(io) } {
        Ok(contexts) => Some(OpenContexts(contexts)),
        Err(error) => {
            let status = crate::image_api::context_errno(error);
            return ticket.fail_after(status, None, move || unsafe { output.publish_failure() });
        }
    };
    // Both private pairs are owned before the worker can outlive the caller's ioctx.
    let retained = Arc::clone(&ticket.completion);
    let queued = crate::aio_lifecycle::submit(move || {
        let status = match crate::image_api::open_public(
            contexts.into_pair(),
            reader.map(OpenContexts::into_pair),
            &selector,
            snapshot.as_deref(),
            by_id,
        ) {
            Ok(image_handle) => {
                unsafe { output.publish(image_handle) };
                0
            }
            Err(status) => {
                unsafe { output.publish_failure() };
                status
            }
        };
        // User code never runs on a lifecycle worker.
        crate::aio_dispatch::submit(move || retained.finish(status as isize, None));
    });
    if let Err(error) = queued {
        let output = OpenOutput(image);
        return ticket.fail_after(error, None, move || unsafe { output.publish_failure() });
    }
    ticket.commit();
    0
}

/// Open a writable head by name, or select an immutable named snapshot.
///
/// # Safety
/// The input ioctx remains valid through submission; the output slot remains
/// writable until completion. A successful image must later be closed.
#[cfg(feature = "experimental-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_open(
    io: *mut c_void,
    name: *const c_char,
    image: *mut *mut c_void,
    snap_name: *const c_char,
    completion: *mut c_void,
) -> c_int {
    unsafe { open_writable(io, name, image, snap_name, completion, false) }
}

/// Open a writable head by ID, or select an immutable named snapshot.
///
/// # Safety
/// The same ownership contract as `rbd_aio_open` applies.
#[cfg(feature = "experimental-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_open_by_id(
    io: *mut c_void,
    id: *const c_char,
    image: *mut *mut c_void,
    snap_name: *const c_char,
    completion: *mut c_void,
) -> c_int {
    unsafe { open_writable(io, id, image, snap_name, completion, true) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI32, AtomicIsize, AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier, Condvar, Mutex, mpsc};

    fn test_completion(callback: Callback, arg: usize) -> Arc<Completion> {
        crate::aio_dispatch::initialize().unwrap();
        allocate_completion(arg, callback, std::ptr::null_mut())
    }

    /// A C handle's first word points at the completion itself, so resolving
    /// a C handle is the identity (spec section 7).
    #[test]
    fn a_c_handle_points_at_its_own_completion() {
        let completion = test_completion(None, 0);
        let handle = Arc::as_ptr(&completion).cast_mut().cast();
        assert_eq!(
            unsafe { resolve(handle) as usize },
            Arc::as_ptr(&completion) as usize
        );
        assert_eq!(completion.public.load(Ordering::Relaxed), handle);
    }

    /// The pre-callback finisher (spec section 7) runs after the core result
    /// and before the user callback, under the state lock, and may adjust the
    /// result: a waiter or `get_return_value` can never observe the un-adjusted
    /// value.
    #[test]
    fn the_finisher_runs_before_the_callback_and_may_adjust_the_result() {
        static ORDER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        unsafe extern "C" fn cb(_handle: *mut c_void, _arg: *mut c_void) {
            ORDER.store(2, Ordering::SeqCst);
        }
        let completion = test_completion(Some(cb), 0);
        {
            let mut state = completion.lock();
            state.finisher = Some(Box::new(|result: &mut isize| {
                *result += 100;
                ORDER.store(1, Ordering::SeqCst);
            }));
        }
        completion.finish(5, None);
        assert_eq!(
            completion.lock().result,
            105,
            "the finisher adjusted the result before it was observed"
        );
        assert_eq!(
            ORDER.load(Ordering::SeqCst),
            2,
            "the callback ran after the finisher"
        );
    }

    /// A synchronously refused submission takes its finisher back: the
    /// retained captures are released at once, the finisher never runs, and
    /// the completion takes a new finisher on reuse. A completion that still
    /// carries one is refused without running the submission.
    #[cfg(feature = "librbd-cxx")]
    #[test]
    fn a_refused_submission_removes_its_finisher() {
        static RELEASED: AtomicUsize = AtomicUsize::new(0);
        static RAN: AtomicUsize = AtomicUsize::new(0);
        struct Guard;
        impl Drop for Guard {
            fn drop(&mut self) {
                RELEASED.fetch_add(1, Ordering::SeqCst);
            }
        }
        let completion = test_completion(None, 0);
        let handle = completion.public_handle();
        let retained = Guard;
        let finisher: Finisher = Box::new(move |_result: &mut isize| {
            RAN.fetch_add(1, Ordering::SeqCst);
            drop(retained);
        });
        let status = unsafe { submit_with_finisher(handle, finisher, || -libc::EINVAL) };
        assert_eq!(status, -libc::EINVAL);
        assert_eq!(RELEASED.load(Ordering::SeqCst), 1);
        assert!(completion.lock().finisher.is_none());
        // Reuse: a new finisher installs and runs on completion.
        let status =
            unsafe { submit_with_finisher(handle, Box::new(|r: &mut isize| *r += 1), || 0) };
        assert_eq!(status, 0);
        // Still in flight: a second submission is refused, the first stays.
        let mut second_ran = false;
        let status = unsafe {
            submit_with_finisher(handle, Box::new(|_r: &mut isize| {}), || {
                second_ran = true;
                0
            })
        };
        assert_eq!(status, -libc::EINVAL);
        assert!(!second_ran);
        completion.finish(5, None);
        assert_eq!(completion.lock().result, 6);
        assert_eq!(RAN.load(Ordering::SeqCst), 0);
    }

    /// A completion dropped before its finisher runs (submit refused) still
    /// releases what the finisher retained: the finisher's captures are dropped
    /// with the state, so a retained guard's `Drop` fires (the closure body
    /// itself is not invoked).
    #[test]
    fn a_dropped_completion_releases_what_its_finisher_retained() {
        static RELEASED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        struct Guard;
        impl Drop for Guard {
            fn drop(&mut self) {
                RELEASED.fetch_add(1, Ordering::SeqCst);
            }
        }
        let completion = test_completion(None, 0);
        {
            let mut state = completion.lock();
            let retained = Guard;
            state.finisher = Some(Box::new(move |_result: &mut isize| {
                drop(retained);
            }));
        }
        drop(completion);
        assert_eq!(
            RELEASED.load(Ordering::SeqCst),
            1,
            "dropping the completion released the finisher's retained capture"
        );
    }

    /// One completion object behind a C handle and a C++ wrapper: the
    /// callback and poll see the public handle (the wrapper), and releasing
    /// through the wrapper drops the completion reference and frees the
    /// wrapper with the global sized `operator delete`.
    #[cfg(feature = "librbd-cxx")]
    #[test]
    fn a_wrapper_shares_its_completion_and_releases_through_its_handle() {
        struct Seen {
            handle: AtomicUsize,
            arg: AtomicUsize,
        }
        unsafe extern "C" fn see(handle: *mut c_void, arg: *mut c_void) {
            let seen = unsafe { &*arg.cast::<Seen>() };
            seen.handle.store(handle as usize, Ordering::Release);
            seen.arg.store(arg as usize, Ordering::Release);
        }
        let seen = Box::leak(Box::new(Seen {
            handle: AtomicUsize::new(usize::MAX),
            arg: AtomicUsize::new(usize::MAX),
        }));
        // Wrapper storage: 8 bytes, first word = the completion.
        let wrapper = unsafe { gnucxx::gnu_new(core::mem::size_of::<u64>()).cast::<u64>() };
        let completion = allocate_completion(
            std::ptr::from_ref(seen).cast::<c_void>().cast_mut() as usize,
            Some(see),
            wrapper.cast::<c_void>(),
        );
        let public = completion.public.load(Ordering::Relaxed);
        assert_eq!(public, wrapper.cast::<c_void>());
        // The wrapper owns one reference, as the C++ constructor's does.
        unsafe { wrapper.write(Arc::into_raw(Arc::clone(&completion)) as u64) };
        // The C entry points resolve the wrapper's first word.
        assert_eq!(
            unsafe { rbd_aio_get_arg(wrapper.cast::<c_void>()) },
            std::ptr::from_ref(seen).cast::<c_void>().cast_mut()
        );
        assert_eq!(unsafe { rbd_aio_is_complete(wrapper.cast::<c_void>()) }, 0);
        // The event queue hands back the public handle, not the completion.
        let events = Arc::new(crate::image_api::quiesce::ImageEvents::default());
        let raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        assert!(raw >= 0);
        let fd = unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(raw) };
        assert_eq!(events.register(std::os::fd::AsRawFd::as_raw_fd(&fd), 2), 0);
        completion.lock().events = Some(Arc::clone(&events));
        completion.finish(7, None);
        assert_eq!(seen.handle.load(Ordering::Acquire), public as usize);
        assert_eq!(
            seen.arg.load(Ordering::Acquire),
            std::ptr::from_ref(seen) as usize
        );
        assert_eq!(unsafe { rbd_aio_wait_for_complete(public) }, 0);
        assert_eq!(unsafe { rbd_aio_get_return_value(public) }, 7);
        let mut output = [std::ptr::null_mut(); 1];
        assert_eq!(events.poll(&mut output), 1);
        assert_eq!(output[0], public);
        assert_eq!(Arc::strong_count(&completion), 2);
        // Releasing through the wrapper drops the completion reference ...
        unsafe { rbd_aio_release(wrapper.cast::<c_void>()) };
        assert_eq!(Arc::strong_count(&completion), 1);
        // ... and frees the wrapper storage with operator delete.
    }

    /// A C++ wrapper whose allocation failed carries `pc = null`: every
    /// entry point answers the section 12 value without touching storage.
    #[test]
    fn a_null_pc_wrapper_answers_the_empty_handle_values() {
        #[cfg(feature = "librbd-cxx")]
        let wrapper: *mut u64 =
            unsafe { gnucxx::gnu_new(core::mem::size_of::<u64>()).cast::<u64>() };
        #[cfg(not(feature = "librbd-cxx"))]
        let wrapper: *mut u64 = Box::leak(Box::new(0_u64));
        unsafe { wrapper.write(0) };
        let handle = wrapper.cast::<c_void>();
        assert_eq!(unsafe { rbd_aio_is_complete(handle) }, 0);
        assert_eq!(
            unsafe { rbd_aio_get_return_value(handle) },
            -libc::EINVAL as isize
        );
        assert_eq!(unsafe { rbd_aio_get_arg(handle) }, std::ptr::null_mut());
        assert_eq!(unsafe { rbd_aio_wait_for_complete(handle) }, -libc::EINVAL);
        unsafe { rbd_aio_release(handle) };
        #[cfg(not(feature = "librbd-cxx"))]
        unsafe {
            drop(Box::from_raw(wrapper));
        }
    }

    #[test]
    fn callback_can_wait_for_a_later_callback_on_the_same_image() {
        struct WaitContext {
            later: usize,
            entered: mpsc::Sender<()>,
            returned: mpsc::Sender<()>,
            calls: AtomicUsize,
        }
        unsafe extern "C" fn first(_: *mut c_void, arg: *mut c_void) {
            let ctx = unsafe { &*arg.cast::<WaitContext>() };
            ctx.entered.send(()).unwrap();
            assert_eq!(
                unsafe { rbd_aio_wait_for_complete(ctx.later as *mut c_void) },
                0
            );
            ctx.returned.send(()).unwrap();
        }
        unsafe extern "C" fn second(_: *mut c_void, arg: *mut c_void) {
            let ctx = unsafe { &*arg.cast::<WaitContext>() };
            ctx.calls.fetch_add(1, Ordering::SeqCst);
        }
        let (entered_tx, entered_rx) = mpsc::channel();
        let (returned_tx, returned_rx) = mpsc::channel();
        let ctx = Box::into_raw(Box::new(WaitContext {
            later: 0,
            entered: entered_tx,
            returned: returned_tx,
            calls: AtomicUsize::new(0),
        }));
        let later = test_completion(Some(second), ctx as usize);
        unsafe { (*ctx).later = Arc::as_ptr(&later) as usize };
        let earlier = test_completion(Some(first), ctx as usize);
        let (image, _image_storage) = fake_image();
        earlier.bind_image_callback(image).unwrap();
        later.bind_image_callback(image).unwrap();
        earlier.finish(0, None);
        if entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .is_err()
        {
            rustyrados::diag!(
                "WARNING TIMEOUT callback entry exceeded 5s (nested completion test)"
            );
            panic!("callback did not start");
        }
        later.finish(0, None);
        if returned_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .is_err()
        {
            rustyrados::diag!(
                "WARNING TIMEOUT nested callback wait exceeded 5s (nested completion test)"
            );
            panic!("nested completion did not finish");
        }
        assert_eq!(
            unsafe { rbd_aio_wait_for_complete(Arc::as_ptr(&earlier).cast_mut().cast()) },
            0
        );
        assert_eq!(unsafe { (*ctx).calls.load(Ordering::SeqCst) }, 1);
        unsafe { drop(Box::from_raw(ctx)) };
    }

    #[test]
    fn a_finished_operation_does_not_wait_for_an_earlier_callback() {
        let (entered_tx, entered_rx) = mpsc::channel();
        let state = SerialCallbackState {
            active: AtomicUsize::new(0),
            overlap: AtomicUsize::new(0),
            entered: entered_tx,
            release: (Mutex::new(true), Condvar::new()),
        };
        let (image, _image_storage) = fake_image();
        let arg = std::ptr::from_ref(&state).cast::<c_void>().cast_mut() as usize;
        let earlier = test_completion(Some(serial_callback), arg);
        let later = test_completion(Some(serial_callback), arg);
        earlier.bind_image_callback(image).unwrap();
        later.bind_image_callback(image).unwrap();
        later.finish(0, None);
        if entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .is_err()
        {
            rustyrados::diag!("WARNING TIMEOUT later callback exceeded 5s (completion order test)");
            panic!("later callback waited for the earlier operation");
        }
        wait_for_completion(&later);
        assert_eq!(
            unsafe { rbd_aio_is_complete(Arc::as_ptr(&earlier).cast_mut().cast()) },
            0
        );
        earlier.finish(0, None);
        wait_for_completion(&earlier);
        assert_eq!(state.overlap.load(Ordering::Acquire), 0);
    }

    #[test]
    fn callback_can_wait_for_an_earlier_unfinished_callback() {
        struct WaitContext {
            earlier: usize,
            entered: mpsc::Sender<()>,
            returned: mpsc::Sender<()>,
            calls: AtomicUsize,
        }
        unsafe extern "C" fn waiting(_: *mut c_void, arg: *mut c_void) {
            let ctx = unsafe { &*arg.cast::<WaitContext>() };
            ctx.entered.send(()).unwrap();
            assert_eq!(
                unsafe { rbd_aio_wait_for_complete(ctx.earlier as *mut c_void) },
                0
            );
            ctx.returned.send(()).unwrap();
        }
        unsafe extern "C" fn counted(_: *mut c_void, arg: *mut c_void) {
            let ctx = unsafe { &*arg.cast::<WaitContext>() };
            ctx.calls.fetch_add(1, Ordering::SeqCst);
        }
        let (entered_tx, entered_rx) = mpsc::channel();
        let (returned_tx, returned_rx) = mpsc::channel();
        let ctx = Box::into_raw(Box::new(WaitContext {
            earlier: 0,
            entered: entered_tx,
            returned: returned_tx,
            calls: AtomicUsize::new(0),
        }));
        let (image, _image_storage) = fake_image();
        let earlier = test_completion(Some(counted), ctx as usize);
        let later = test_completion(Some(waiting), ctx as usize);
        unsafe { (*ctx).earlier = Arc::as_ptr(&earlier) as usize };
        earlier.bind_image_callback(image).unwrap();
        later.bind_image_callback(image).unwrap();
        later.finish(0, None);
        if entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .is_err()
        {
            rustyrados::diag!("WARNING TIMEOUT callback entry exceeded 5s (earlier-wait test)");
            panic!("later callback did not start");
        }
        earlier.finish(0, None);
        if returned_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .is_err()
        {
            rustyrados::diag!(
                "WARNING TIMEOUT earlier callback wait exceeded 5s (earlier-wait test)"
            );
            panic!("waiting callback did not run the earlier callback");
        }
        wait_for_completion(&later);
        assert_eq!(unsafe { (*ctx).calls.load(Ordering::SeqCst) }, 1);
        unsafe { drop(Box::from_raw(ctx)) };
    }

    #[test]
    fn nested_callback_close_fence_exempts_the_active_callback_stack() {
        let (image, _storage) = fake_image();
        let tracker = tracker_for_image(image as usize);
        let first = tracker.reserve().unwrap();
        let second = tracker.reserve().unwrap();
        let _outer = CurrentImageCallbackGuard::enter(CurrentImageCallback {
            image: image as usize,
            sequence: first,
        });
        let _inner = CurrentImageCallbackGuard::enter(CurrentImageCallback {
            image: image as usize,
            sequence: second,
        });
        let activity = crate::image_api::ImageActivity::default();
        let close = test_completion(None, 0);
        let (tracker, fence, skip) = begin_image_close(image, &activity, &close).unwrap();
        assert_eq!(skip, [first, second]);
        let (settled_tx, settled_rx) = mpsc::channel();
        tracker.after_prefix(fence, skip, Box::new(move || settled_tx.send(()).unwrap()));
        settled_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("WARNING TIMEOUT exempt close prefix exceeded 5s");
        tracker.complete(first);
        tracker.complete(second);
    }

    #[test]
    fn callback_waiting_for_callback_free_close_drains_prior_callbacks() {
        struct CloseWait {
            image: usize,
            activity: crate::image_api::ImageActivity,
            close: Arc<Completion>,
            entered: mpsc::Sender<()>,
            done: mpsc::Sender<()>,
            prior_calls: AtomicUsize,
        }
        unsafe extern "C" fn first(_: *mut c_void, arg: *mut c_void) {
            let context = unsafe { &*arg.cast::<CloseWait>() };
            let (tracker, fence, skip) = begin_image_close(
                context.image as *mut c_void,
                &context.activity,
                &context.close,
            )
            .unwrap();
            start_image_close(tracker, fence, skip, Arc::clone(&context.close), || 0).unwrap();
            context.entered.send(()).unwrap();
            assert_eq!(
                unsafe { rbd_aio_wait_for_complete(Arc::as_ptr(&context.close).cast_mut().cast()) },
                0
            );
            context.done.send(()).unwrap();
        }
        unsafe extern "C" fn prior(_: *mut c_void, arg: *mut c_void) {
            let context = unsafe { &*arg.cast::<CloseWait>() };
            context.prior_calls.fetch_add(1, Ordering::SeqCst);
        }
        let (entered_tx, entered_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let (image, _storage) = fake_image();
        let context = Box::into_raw(Box::new(CloseWait {
            image: image as usize,
            activity: crate::image_api::ImageActivity::default(),
            close: test_completion(None, 0),
            entered: entered_tx,
            done: done_tx,
            prior_calls: AtomicUsize::new(0),
        }));
        let first = test_completion(Some(first), context as usize);
        let prior = test_completion(Some(prior), context as usize);
        first.bind_image_callback(image).unwrap();
        prior.bind_image_callback(image).unwrap();
        first.finish(0, None);
        if entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .is_err()
        {
            rustyrados::diag!(
                "WARNING TIMEOUT callback close entry exceeded 5s (callback-free close test)"
            );
            panic!("callback did not enter");
        }
        prior.finish(0, None);
        if done_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .is_err()
        {
            rustyrados::diag!(
                "WARNING TIMEOUT callback close wait exceeded 5s (callback-free close test)"
            );
            panic!("close did not complete");
        }
        assert_eq!(
            unsafe { rbd_aio_wait_for_complete(Arc::as_ptr(&first).cast_mut().cast()) },
            0
        );
        assert_eq!(unsafe { (*context).prior_calls.load(Ordering::SeqCst) }, 1);
        unsafe { drop(Box::from_raw(context)) };
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn eventfd_completion_is_pollable_without_an_extra_release_obligation() {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        let raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        assert!(raw >= 0);
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let events = Arc::new(crate::image_api::quiesce::ImageEvents::default());
        assert_eq!(events.register(fd.as_raw_fd(), 2), 0);
        let completion = test_completion(None, 0);
        completion.lock().events = Some(Arc::clone(&events));
        completion.finish(73, None);
        let mut count = 0u64;
        assert_eq!(
            unsafe { libc::read(fd.as_raw_fd(), std::ptr::from_mut(&mut count).cast(), 8) },
            8
        );
        assert_eq!(count, 1);
        assert_eq!(Arc::strong_count(&completion), 2);
        let mut output = [std::ptr::null_mut(); 2];
        assert_eq!(events.poll(&mut output), 1);
        assert_eq!(output[0], Arc::as_ptr(&completion).cast_mut().cast());
        assert_eq!(unsafe { rbd_aio_get_return_value(output[0]) }, 73);
        assert_eq!(Arc::strong_count(&completion), 1);
        assert_eq!(events.poll(&mut output), 0);
        // The event queue never closes the consumer's descriptor.
        drop(events);
        assert!(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) } >= 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn closing_an_event_queue_releases_unpolled_completions() {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        let raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        assert!(raw >= 0);
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let events = Arc::new(crate::image_api::quiesce::ImageEvents::default());
        assert_eq!(events.register(fd.as_raw_fd(), 2), 0);
        let completion = test_completion(None, 0);
        completion.lock().events = Some(Arc::clone(&events));
        completion.finish(0, None);
        assert_eq!(Arc::strong_count(&completion), 2);
        drop(events);
        assert_eq!(Arc::strong_count(&completion), 1);
    }

    fn wait_for_completion(completion: &Completion) {
        // The public path: it registers as a waiter, so the completion knows
        // to wake it.
        assert_eq!(
            unsafe {
                rbd_aio_wait_for_complete(
                    std::ptr::from_ref(completion).cast_mut().cast::<c_void>(),
                )
            },
            0
        );
    }

    /// A unique image address whose callback strand retires with the guard,
    /// as an image handle's drop retires it.
    struct FakeImage(Box<u8>);

    impl Drop for FakeImage {
        fn drop(&mut self) {
            retire_image_callbacks(std::ptr::from_ref(&*self.0) as usize);
        }
    }

    fn fake_image() -> (*mut c_void, FakeImage) {
        let storage = Box::new(0_u8);
        let image = std::ptr::from_ref(&*storage).cast_mut().cast::<c_void>();
        (image, FakeImage(storage))
    }

    /// The cached strand binds the same tracker the registry hands to a
    /// close, and reservations made through either way order against each other.
    #[test]
    fn a_cached_strand_reserves_on_the_registry_tracker() {
        let (image, _guard) = fake_image();
        let strand = ImageStrand::default();
        let cached = test_completion(Some(observe), 0);
        let direct = test_completion(Some(observe), 0);
        cached
            .bind_strand(image, || Arc::clone(strand.tracker(image as usize)))
            .unwrap();
        direct.bind_image_callback(image).unwrap();
        let registry = tracker_for_image(image as usize);
        assert!(Arc::ptr_eq(strand.tracker(image as usize), &registry));
        let sequences: Vec<u64> = [&cached, &direct]
            .iter()
            .map(|c| c.lock().image_callback.as_ref().unwrap().sequence)
            .collect();
        assert_eq!(sequences[1], sequences[0] + 1);
        for c in [&cached, &direct] {
            let sequence = c.lock().image_callback.take().unwrap().sequence;
            registry.complete(sequence);
        }
    }

    /// Per-operation cost of reaching the image strand: the registry (global
    /// mutex + hash) against the handle's cached strand, with T threads.
    /// `cargo test -p rbd-ffi --features experimental-aio --release -- --ignored strand_lookup_cost --nocapture`
    #[test]
    #[ignore = "T4: micro benchmark"]
    fn strand_lookup_cost_registry_against_cached_strand() {
        const OPS: usize = 400_000;
        for threads in [1_usize, 4] {
            let (image, _guard) = fake_image();
            let strand = Arc::new(ImageStrand::default());
            let _ = strand.tracker(image as usize);
            let address = image as usize;
            let run = |cached: bool| {
                let start = std::time::Instant::now();
                std::thread::scope(|scope| {
                    for _ in 0..threads {
                        let strand = Arc::clone(&strand);
                        scope.spawn(move || {
                            for _ in 0..OPS {
                                let tracker = if cached {
                                    Arc::clone(strand.tracker(address))
                                } else {
                                    tracker_for_image(address)
                                };
                                std::hint::black_box(&tracker);
                            }
                        });
                    }
                });
                start.elapsed().as_nanos() as f64 / (OPS * threads) as f64
            };
            let registry = run(false);
            let cached = run(true);
            println!("threads {threads}: registry {registry:.1} ns/op, cached {cached:.1} ns/op");
        }
    }

    struct Observation {
        calls: AtomicUsize,
        result: AtomicIsize,
        done: AtomicI32,
    }

    unsafe extern "C" fn observe(handle: *mut c_void, arg: *mut c_void) {
        let observation = unsafe { &*arg.cast::<Observation>() };
        observation.result.store(
            unsafe { rbd_aio_get_return_value(handle) },
            Ordering::Release,
        );
        observation
            .done
            .store(unsafe { rbd_aio_is_complete(handle) }, Ordering::Release);
        observation.calls.fetch_add(1, Ordering::Release);
    }

    unsafe extern "C" fn release_from_callback(handle: *mut c_void, arg: *mut c_void) {
        let calls = unsafe { &*arg.cast::<AtomicUsize>() };
        calls.fetch_add(1, Ordering::Release);
        unsafe { rbd_aio_release(handle) };
    }

    struct HeldCallback {
        entered: mpsc::Sender<()>,
        release: (Mutex<bool>, Condvar),
    }

    unsafe extern "C" fn hold_callback(_handle: *mut c_void, arg: *mut c_void) {
        let gate = unsafe { &*arg.cast::<HeldCallback>() };
        gate.entered.send(()).expect("callback entered");
        let (lock, changed) = &gate.release;
        let mut released = lock.lock().unwrap_or_else(|poison| poison.into_inner());
        while !*released {
            released = changed
                .wait(released)
                .unwrap_or_else(|poison| poison.into_inner());
        }
    }

    struct SelfCloseCallback {
        activity: Arc<crate::image_api::ImageActivity>,
        image: *mut c_void,
        close_completion: Arc<Completion>,
        result: mpsc::Sender<(bool, u64)>,
        callback_returned: Arc<AtomicUsize>,
    }

    unsafe extern "C" fn close_from_callback(_handle: *mut c_void, arg: *mut c_void) {
        let state = unsafe { &*arg.cast::<SelfCloseCallback>() };
        let (tracker, fence, self_sequence) =
            begin_image_close(state.image, &state.activity, &state.close_completion)
                .expect("begin close");
        let found_self = !self_sequence.is_empty();
        let worker = start_image_close(
            tracker,
            fence,
            self_sequence,
            Arc::clone(&state.close_completion),
            || 0,
        );
        assert!(worker.is_ok(), "start self-close worker");
        state.callback_returned.store(1, Ordering::Release);
        state
            .result
            .send((found_self, fence))
            .expect("self-close result");
    }

    struct CloseCallbackState {
        original_returned: Arc<AtomicUsize>,
        result: mpsc::Sender<()>,
    }

    unsafe extern "C" fn observe_close(_handle: *mut c_void, arg: *mut c_void) {
        let state = unsafe { &*arg.cast::<CloseCallbackState>() };
        assert_eq!(state.original_returned.load(Ordering::Acquire), 1);
        state.result.send(()).expect("close callback");
    }

    struct SerialCallbackState {
        active: AtomicUsize,
        overlap: AtomicUsize,
        entered: mpsc::Sender<()>,
        release: (Mutex<bool>, Condvar),
    }

    unsafe extern "C" fn serial_callback(_handle: *mut c_void, arg: *mut c_void) {
        let state = unsafe { &*arg.cast::<SerialCallbackState>() };
        let active = state.active.fetch_add(1, Ordering::AcqRel);
        if active != 0 {
            state.overlap.fetch_add(1, Ordering::AcqRel);
        }
        state.entered.send(()).expect("callback entered");
        let (lock, changed) = &state.release;
        let mut released = lock.lock().unwrap_or_else(|poison| poison.into_inner());
        while !*released {
            released = changed
                .wait(released)
                .unwrap_or_else(|poison| poison.into_inner());
        }
        state.active.fetch_sub(1, Ordering::AcqRel);
    }

    #[test]
    fn close_completion_waits_for_an_earlier_image_callback() {
        let (entered_tx, entered_rx) = mpsc::channel();
        let gate = HeldCallback {
            entered: entered_tx,
            release: (Mutex::new(false), Condvar::new()),
        };
        let mut raw = std::ptr::null_mut();
        assert_eq!(
            unsafe {
                rbd_aio_create_completion(
                    std::ptr::from_ref(&gate).cast_mut().cast(),
                    Some(hold_callback),
                    &mut raw,
                )
            },
            0
        );
        let ticket = unsafe { Ticket::claim(raw) }.expect("claim");
        let completion = Arc::clone(&ticket.completion);
        let (image, _image_storage) = fake_image();
        ticket.bind_image_callback(image).expect("bind callback");
        ticket.commit();
        let callback = thread::spawn(move || completion.finish(0, None));
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("callback entered");

        let activity = Arc::new(crate::image_api::ImageActivity::default());
        let close_completion = test_completion(None, 0);
        let (tracker, fence, self_sequence) =
            begin_image_close(image, &activity, &close_completion).expect("begin close");
        assert!(self_sequence.is_empty());
        let (closed_tx, closed_rx) = mpsc::channel();
        tracker.after_prefix(
            fence,
            self_sequence,
            Box::new(move || closed_tx.send(()).expect("close completed")),
        );
        assert!(matches!(
            closed_rx.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));

        {
            let (lock, changed) = &gate.release;
            *lock.lock().unwrap_or_else(|poison| poison.into_inner()) = true;
            changed.notify_all();
        }
        closed_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("close waited for callback");
        callback.join().expect("callback thread");
        unsafe { rbd_aio_release(raw) };
    }

    /// NT-aio-03: closes whose completion waits for a held earlier callback
    /// occupy no lifecycle worker. Twice the worker bound of such closes all
    /// run their blocking close on at most the bound of reused threads, and
    /// no completion overtakes its held prefix.
    #[test]
    fn held_close_prefixes_reuse_a_bounded_lifecycle_pool() {
        let closes = crate::aio_lifecycle::limit() * 2;
        let (ran_tx, ran_rx) = mpsc::channel();
        let mut pending = Vec::new();
        for _ in 0..closes {
            let (image, storage) = fake_image();
            let tracker = tracker_for_image(image as usize);
            let held = tracker.reserve().unwrap();
            let activity = crate::image_api::ImageActivity::default();
            let close = test_completion(None, 0);
            let (tracker, fence, skip) = begin_image_close(image, &activity, &close).unwrap();
            let ran = ran_tx.clone();
            start_image_close(
                Arc::clone(&tracker),
                fence,
                skip,
                Arc::clone(&close),
                move || {
                    ran.send(thread::current().id()).unwrap();
                    0
                },
            )
            .unwrap();
            pending.push((tracker, held, close, storage));
        }
        let mut workers = std::collections::HashSet::new();
        for _ in 0..closes {
            workers.insert(
                ran_rx
                    .recv_timeout(std::time::Duration::from_secs(10))
                    .expect("WARNING TIMEOUT lifecycle close exceeded 10s"),
            );
        }
        assert!(
            workers.len() <= crate::aio_lifecycle::limit(),
            "{} close threads for {closes} closes",
            workers.len()
        );
        for (_, _, close, _) in &pending {
            assert!(!close.lock().done, "close overtook its held callback");
        }
        for (tracker, held, close, _) in &pending {
            tracker.complete(*held);
            wait_for_completion(close);
        }
    }

    #[test]
    fn close_submitted_by_an_image_callback_exempts_that_callback() {
        let (result_tx, result_rx) = mpsc::channel();
        let (close_tx, close_rx) = mpsc::channel();
        let activity = Arc::new(crate::image_api::ImageActivity::default());
        let (image, _image_storage) = fake_image();
        let callback_returned = Arc::new(AtomicUsize::new(0));
        let close_state = CloseCallbackState {
            original_returned: Arc::clone(&callback_returned),
            result: close_tx,
        };
        let close_completion = test_completion(
            Some(observe_close),
            std::ptr::from_ref(&close_state).cast::<c_void>().cast_mut() as usize,
        );
        let state = SelfCloseCallback {
            activity: Arc::clone(&activity),
            image,
            close_completion: Arc::clone(&close_completion),
            result: result_tx,
            callback_returned: Arc::clone(&callback_returned),
        };
        let completion = test_completion(
            Some(close_from_callback),
            std::ptr::from_ref(&state).cast::<c_void>().cast_mut() as usize,
        );
        completion
            .bind_image_callback(image)
            .expect("bind image callback");

        completion.finish(0, None);
        let (found_self, fence) = result_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("self-close completed");
        assert!(found_self);
        assert!(fence > 0);
        close_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("serialized close callback");
        wait_for_completion(&close_completion);
        assert_eq!(callback_returned.load(Ordering::Acquire), 1);
    }

    #[test]
    fn simultaneous_completions_for_one_image_do_not_overlap_callbacks() {
        let (entered_tx, entered_rx) = mpsc::channel();
        let state = SerialCallbackState {
            active: AtomicUsize::new(0),
            overlap: AtomicUsize::new(0),
            entered: entered_tx,
            release: (Mutex::new(false), Condvar::new()),
        };
        let (image, _image_storage) = fake_image();
        let first = test_completion(
            Some(serial_callback),
            std::ptr::from_ref(&state).cast::<c_void>().cast_mut() as usize,
        );
        let second = test_completion(
            Some(serial_callback),
            std::ptr::from_ref(&state).cast::<c_void>().cast_mut() as usize,
        );
        first
            .bind_image_callback(image)
            .expect("bind first callback");
        second
            .bind_image_callback(image)
            .expect("bind second callback");

        let barrier = Arc::new(Barrier::new(3));
        let (queued_tx, queued_rx) = mpsc::channel();
        let first_worker = {
            let barrier = Arc::clone(&barrier);
            let completion = Arc::clone(&first);
            thread::spawn(move || {
                barrier.wait();
                completion.finish(0, None);
            })
        };
        let second_worker = {
            let barrier = Arc::clone(&barrier);
            let completion = Arc::clone(&second);
            thread::spawn(move || {
                barrier.wait();
                completion.finish(0, None);
                queued_tx.send(()).expect("second completion queued");
            })
        };
        barrier.wait();

        entered_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("one callback entered");
        queued_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("second completion queued");
        let tracker = tracker_for_image(image as usize);
        let mut executor = tracker.executor.lock();
        while executor.pending.len() != 1 {
            executor = tracker
                .executor
                .changed
                .wait(executor)
                .unwrap_or_else(|poison| poison.into_inner());
        }
        assert!(matches!(
            entered_rx.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        assert_eq!(state.active.load(Ordering::Acquire), 1);
        assert_eq!(state.overlap.load(Ordering::Acquire), 0);
        drop(executor);

        {
            let (lock, changed) = &state.release;
            *lock.lock().unwrap_or_else(|poison| poison.into_inner()) = true;
            changed.notify_all();
        }
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("other callback entered");
        wait_for_completion(&first);
        wait_for_completion(&second);
        first_worker.join().expect("first completion worker");
        second_worker.join().expect("second completion worker");
        assert_eq!(state.active.load(Ordering::Acquire), 0);
        assert_eq!(state.overlap.load(Ordering::Acquire), 0);
    }

    #[test]
    fn callback_issues_and_waits_for_a_second_io_through_the_provider_drain() {
        static PENDING: Mutex<Option<Arc<Completion>>> = Mutex::new(None);
        unsafe extern "C" fn op(which: u32, _: *mut std::ffi::c_void) -> i32 {
            match which {
                1 => 1,
                2 => {
                    let pending = PENDING
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner())
                        .take();
                    match pending {
                        // The provider delivers the awaited completion from
                        // inside the drain, as our librados does.
                        Some(completion) => {
                            completion.finish(0, None);
                            1
                        }
                        None => 0,
                    }
                }
                _ => -libc::EINVAL,
            }
        }
        struct Ctx {
            second: usize,
            returned: mpsc::Sender<i32>,
            order: mpsc::Sender<u8>,
            calls: AtomicUsize,
        }
        unsafe extern "C" fn first(_: *mut c_void, arg: *mut c_void) {
            let ctx = unsafe { &*arg.cast::<Ctx>() };
            // Real callbacks submit here (rbd_aio_write) and then wait.
            let status = unsafe { rbd_aio_wait_for_complete(ctx.second as *mut c_void) };
            ctx.returned.send(status).unwrap();
            ctx.order.send(2).unwrap();
        }
        unsafe extern "C" fn second(_: *mut c_void, arg: *mut c_void) {
            let ctx = unsafe { &*arg.cast::<Ctx>() };
            ctx.calls.fetch_add(1, Ordering::SeqCst);
            ctx.order.send(1).unwrap();
        }
        let (returned_tx, returned) = mpsc::channel();
        let (order_tx, order) = mpsc::channel();
        let ctx = Box::into_raw(Box::new(Ctx {
            second: 0,
            returned: returned_tx,
            order: order_tx,
            calls: AtomicUsize::new(0),
        }));
        let second = test_completion(Some(second), ctx as usize);
        let first = test_completion(Some(first), ctx as usize);
        unsafe { (*ctx).second = Arc::as_ptr(&second) as usize };
        let (image, storage) = fake_image();
        first.bind_image_callback(image).unwrap();
        second.bind_image_callback(image).unwrap();
        *PENDING.lock().unwrap_or_else(|poison| poison.into_inner()) = Some(Arc::clone(&second));
        TEST_CALLBACK_OP.with(|slot| slot.set(Some(op)));
        // The first completion is delivered on the completing thread and its
        // callback waits for the second one, which the provider drain runs.
        first.finish(0, None);
        TEST_CALLBACK_OP.with(|slot| slot.set(None));
        let status = match returned.recv_timeout(std::time::Duration::from_secs(5)) {
            Ok(status) => status,
            Err(_) => {
                rustyrados::diag!(
                    "WARNING TIMEOUT nested second I/O exceeded 5s (callback drain test)"
                );
                panic!("callback wait for a second I/O did not return");
            }
        };
        assert_eq!(status, 0);
        let next = |operation: &str| match order.recv_timeout(std::time::Duration::from_secs(5)) {
            Ok(value) => value,
            Err(_) => {
                rustyrados::diag!("WARNING TIMEOUT {operation} exceeded 5s (callback drain test)");
                panic!("{operation} timed out");
            }
        };
        assert_eq!(next("second callback before the waiter"), 1);
        assert_eq!(next("waiter after the second callback"), 2);
        assert_eq!(unsafe { (*ctx).calls.load(Ordering::SeqCst) }, 1);
        unsafe { drop(Box::from_raw(ctx)) };
        drop(storage);
    }

    #[test]
    fn local_dispatch_reentrant_image_wait_survives_callback_worker_spawn_failure() {
        struct Context {
            later: Arc<Completion>,
            returned: mpsc::Sender<i32>,
        }
        unsafe extern "C" fn first(_: *mut c_void, arg: *mut c_void) {
            let ctx = unsafe { &*arg.cast::<Context>() };
            let handle = Arc::as_ptr(&ctx.later).cast_mut().cast();
            // A submission rejected during this callback enters the local
            // queue, while its callback belongs to this same image strand.
            let ticket = unsafe { Ticket::claim(handle) }.unwrap();
            ticket.fail(-libc::EINVAL, None);
            let status = unsafe { rbd_aio_wait_for_complete(handle) };
            let _ = ctx.returned.send(status);
        }
        unsafe extern "C" fn noop(_: *mut c_void, _: *mut c_void) {}
        crate::aio_dispatch::initialize().unwrap();
        let (tx, rx) = mpsc::channel();
        let later = test_completion(Some(noop), 0);
        let ctx = Arc::new(Context {
            later,
            returned: tx,
        });
        let earlier = test_completion(Some(first), Arc::as_ptr(&ctx) as usize);
        let (image, storage) = fake_image();
        earlier.bind_image_callback(image).unwrap();
        ctx.later.bind_image_callback(image).unwrap();
        crate::aio_dispatch::submit(move || {
            let _retained = (ctx, storage);
            TEST_WORKER_SPAWN_FAILURE.set(true);
            earlier.finish(0, None);
            TEST_WORKER_SPAWN_FAILURE.set(false);
        });
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(5))
                .expect("WARNING TIMEOUT local image callback wait exceeded 5s"),
            0
        );
    }

    #[test]
    fn inline_callback_drains_delivery_after_worker_spawn_failure() {
        unsafe extern "C" fn finish_second(_: *mut c_void, arg: *mut c_void) {
            let second = unsafe { &*arg.cast::<Arc<Completion>>() };
            second.finish(7, None);
        }
        unsafe extern "C" fn noop(_: *mut c_void, _: *mut c_void) {}

        let second = test_completion(Some(noop), 0);
        let first = test_completion(Some(finish_second), std::ptr::from_ref(&second) as usize);
        let (image, _storage) = fake_image();
        first.bind_image_callback(image).unwrap();
        second.bind_image_callback(image).unwrap();
        TEST_INLINE.with(|inline| inline.set(true));
        TEST_WORKER_SPAWN_FAILURE.with(|fail| fail.set(true));
        first.finish(0, None);
        TEST_WORKER_SPAWN_FAILURE.with(|fail| fail.set(false));
        TEST_INLINE.with(|inline| inline.set(false));
        assert!(first.lock().done);
        assert!(
            second.lock().done,
            "accepted delivery was stranded without a worker"
        );
        assert_eq!(second.lock().result, 7);
    }

    #[test]
    fn image_callback_runs_on_the_completing_thread_when_the_domain_allows_it() {
        struct Delivery {
            thread: mpsc::Sender<std::thread::ThreadId>,
        }
        unsafe extern "C" fn record(_: *mut c_void, arg: *mut c_void) {
            let delivery = unsafe { &*arg.cast::<Delivery>() };
            delivery.thread.send(std::thread::current().id()).unwrap();
        }
        let (tx, rx) = mpsc::channel();
        let delivery = Box::into_raw(Box::new(Delivery { thread: tx }));
        let completion = test_completion(Some(record), delivery as usize);
        let (image, storage) = fake_image();
        completion.bind_image_callback(image).unwrap();
        let here = std::thread::current().id();
        TEST_INLINE.with(|inline| inline.set(true));
        completion.finish(0, None);
        TEST_INLINE.with(|inline| inline.set(false));
        let ran_on = match rx.recv_timeout(std::time::Duration::from_secs(5)) {
            Ok(thread) => thread,
            Err(_) => {
                rustyrados::diag!(
                    "WARNING TIMEOUT inline callback exceeded 5s (aio completion test)"
                );
                panic!("inline callback did not run");
            }
        };
        assert_eq!(ran_on, here, "callback ran off the completing thread");
        assert_eq!(
            unsafe { rbd_aio_is_complete(Arc::as_ptr(&completion).cast_mut().cast()) },
            1
        );
        unsafe { drop(Box::from_raw(delivery)) };
        drop(storage);
    }

    #[test]
    fn image_callback_strand_lives_until_the_image_retires_it() {
        let (image, image_storage) = fake_image();
        let tracker = tracker_for_image(image as usize);
        let weak = Arc::downgrade(&tracker);
        drop(tracker);
        assert!(
            weak.upgrade().is_some(),
            "an idle open image keeps its strand"
        );
        drop(image_storage);
        assert!(weak.upgrade().is_none());
        assert!(!image_callback_trackers().contains_key(&(image as usize)));
    }

    #[test]
    fn one_callback_worker_serves_operations_between_idle_periods() {
        unsafe extern "C" fn record_thread(_: *mut c_void, arg: *mut c_void) {
            let threads = unsafe { &*arg.cast::<Mutex<Vec<thread::ThreadId>>>() };
            threads
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .push(thread::current().id());
        }
        let threads = Mutex::new(Vec::<thread::ThreadId>::new());
        let arg = std::ptr::from_ref(&threads).cast::<c_void>().cast_mut() as usize;
        let (image, _image_storage) = fake_image();
        for _ in 0..3 {
            // QD1: no callback is reserved between two operations.
            let completion = test_completion(Some(record_thread), arg);
            completion.bind_image_callback(image).unwrap();
            completion.finish(0, None);
            wait_for_completion(&completion);
        }
        let threads = threads
            .into_inner()
            .unwrap_or_else(|poison| poison.into_inner());
        assert_eq!(threads.len(), 3);
        assert!(threads.iter().all(|id| *id == threads[0]));
        assert_ne!(threads[0], thread::current().id());
    }

    #[test]
    fn result_precedes_callback_and_done_follows_it() {
        let observation = Observation {
            calls: AtomicUsize::new(0),
            result: AtomicIsize::new(isize::MIN),
            done: AtomicI32::new(-1),
        };
        let mut raw = std::ptr::null_mut();
        assert_eq!(
            unsafe {
                rbd_aio_create_completion(
                    std::ptr::from_ref(&observation).cast_mut().cast(),
                    Some(observe),
                    &mut raw,
                )
            },
            0
        );
        assert_eq!(
            unsafe { rbd_aio_get_arg(raw) },
            std::ptr::from_ref(&observation).cast_mut().cast()
        );
        let ticket = unsafe { Ticket::claim(raw) }.expect("claim");
        let completion = Arc::clone(&ticket.completion);
        ticket.commit();
        completion.finish(-libc::EIO as isize, None);
        assert_eq!(unsafe { rbd_aio_wait_for_complete(raw) }, 0);
        assert_eq!(observation.calls.load(Ordering::Acquire), 1);
        assert_eq!(
            observation.result.load(Ordering::Acquire),
            -libc::EIO as isize
        );
        assert_eq!(observation.done.load(Ordering::Acquire), 0);
        assert_eq!(unsafe { rbd_aio_is_complete(raw) }, 1);
        unsafe { rbd_aio_release(raw) };
    }

    #[test]
    fn callback_can_release_caller_reference_without_freeing_active_operation() {
        let calls = AtomicUsize::new(0);
        let mut raw = std::ptr::null_mut();
        assert_eq!(
            unsafe {
                rbd_aio_create_completion(
                    std::ptr::from_ref(&calls).cast_mut().cast(),
                    Some(release_from_callback),
                    &mut raw,
                )
            },
            0
        );
        let ticket = unsafe { Ticket::claim(raw) }.expect("claim");
        let retained = Arc::clone(&ticket.completion);
        let weak = Arc::downgrade(&retained);
        ticket.commit();
        retained.finish(0, None);
        assert_eq!(calls.load(Ordering::Acquire), 1);
        drop(retained);
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn a_completion_owned_by_one_operation_rejects_a_second_submission() {
        // The pinned reference performs no reuse detection: a second
        // submission on one completion silently interleaves its result state
        // with no errno. The adapter refuses the second claim with -EINVAL
        // and leaves the first operation's completion untouched: it neither
        // finishes it nor clears its claim.
        let mut raw = std::ptr::null_mut();
        assert_eq!(
            unsafe { rbd_aio_create_completion(std::ptr::null_mut(), None, &mut raw) },
            0
        );
        let first = unsafe { Ticket::claim(raw) }.expect("first claim");
        assert!(matches!(
            unsafe { Ticket::claim(raw) },
            Err(status) if status == -libc::EINVAL
        ));
        assert_eq!(
            unsafe {
                crate::image_api::rbd_aio_read(
                    std::ptr::null_mut(),
                    0,
                    0,
                    std::ptr::null_mut(),
                    raw,
                )
            },
            -libc::EINVAL
        );
        // The first operation still completes exactly once with its result.
        let completion = Arc::clone(&first.completion);
        first.commit();
        completion.finish(7, None);
        wait_for_completion(&completion);
        assert_eq!(unsafe { rbd_aio_get_return_value(raw) }, 7);
        assert_eq!(unsafe { rbd_aio_is_complete(raw) }, 1);
        // A finished completion is also not reusable for a new operation.
        assert!(matches!(
            unsafe { Ticket::claim(raw) },
            Err(status) if status == -libc::EINVAL
        ));
        unsafe { rbd_aio_release(raw) };
    }

    #[test]
    fn a_caller_release_before_completion_keeps_the_operation_deliverable() {
        // The pinned reference deletes the C wrapper inside
        // rbd_aio_release and later dereferences it again from the
        // completion callback (use-after-free). The adapter keeps the
        // completion alive while the operation holds its reference: an
        // early caller release neither frees it nor blocks delivery, and
        // the callback observes the staged result before the done flag.
        let observation = Observation {
            calls: AtomicUsize::new(0),
            result: AtomicIsize::new(isize::MIN),
            done: AtomicI32::new(-1),
        };
        let mut raw = std::ptr::null_mut();
        assert_eq!(
            unsafe {
                rbd_aio_create_completion(
                    std::ptr::from_ref(&observation).cast_mut().cast(),
                    Some(observe),
                    &mut raw,
                )
            },
            0
        );
        let ticket = unsafe { Ticket::claim(raw) }.expect("claim");
        let retained = Arc::clone(&ticket.completion);
        let weak = Arc::downgrade(&retained);
        // The caller gives up its reference while the operation is in flight.
        unsafe { rbd_aio_release(raw) };
        // The operation's own reference (and this test's clone) keep it alive.
        assert_eq!(Arc::strong_count(&retained), 2);
        // Committing consumes the ticket and retires the operation reference.
        ticket.commit();
        assert_eq!(Arc::strong_count(&retained), 1);
        retained.finish(-libc::EIO as isize, None);
        assert_eq!(observation.calls.load(Ordering::Acquire), 1);
        assert_eq!(
            observation.result.load(Ordering::Acquire),
            -libc::EIO as isize
        );
        assert_eq!(observation.done.load(Ordering::Acquire), 0);
        drop(retained);
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn a_rejected_submission_still_completes_its_completion() {
        // The pinned reference accepts every asynchronous submission and
        // reports the result through the completion. A submission that fails
        // before any operation started owns its completion, so a caller that
        // waits for it is released instead of hanging.
        let mut completion = std::ptr::null_mut();
        assert_eq!(
            unsafe { rbd_aio_create_completion(std::ptr::null_mut(), None, &mut completion,) },
            0
        );
        assert_eq!(
            unsafe {
                crate::image_api::rbd_aio_read(
                    std::ptr::null_mut(),
                    0,
                    0,
                    std::ptr::null_mut(),
                    completion,
                )
            },
            0
        );
        assert_eq!(unsafe { rbd_aio_wait_for_complete(completion) }, 0);
        assert_eq!(unsafe { rbd_aio_is_complete(completion) }, 1);
        assert_eq!(
            unsafe { rbd_aio_get_return_value(completion) },
            -libc::EINVAL as isize
        );
        unsafe { rbd_aio_release(completion) };
    }

    /// A job that occupies the local dispatch worker until it is dropped.
    ///
    /// A submission made while the hold is active is queued behind it, so its
    /// own job provably cannot have run: the hold is the only synchronization
    /// the assertions between submission and release need.
    struct DispatchHold(mpsc::Sender<()>);

    impl Drop for DispatchHold {
        fn drop(&mut self) {
            let _ = self.0.send(());
        }
    }

    fn hold_dispatch_worker() -> DispatchHold {
        crate::aio_dispatch::initialize().unwrap();
        let (entered, worker_entered) = mpsc::channel();
        let (release, worker_release) = mpsc::channel();
        crate::aio_dispatch::submit(move || {
            let _ = entered.send(());
            let _ = worker_release.recv();
        });
        worker_entered
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("WARNING TIMEOUT dispatch hold exceeded 5s");
        DispatchHold(release)
    }

    #[test]
    fn rejected_open_nulls_the_output_only_at_completion() {
        // The output slot is untouched between the call and the completion;
        // a failed open writes null as the completion fires (spec section 4).
        // The dispatch worker is held while the call is made: the publish job
        // is queued behind the hold, so "untouched at call time" is asserted
        // without racing the worker.
        let sentinel = std::ptr::dangling_mut::<u8>().cast();
        let mut image = sentinel;
        let mut completion = std::ptr::null_mut();
        assert_eq!(
            unsafe { rbd_aio_create_completion(std::ptr::null_mut(), None, &mut completion,) },
            0
        );
        let hold = hold_dispatch_worker();
        assert_eq!(
            unsafe {
                rbd_aio_open_read_only(
                    std::ptr::null_mut(),
                    c"disk".as_ptr(),
                    &mut image,
                    std::ptr::null(),
                    completion,
                )
            },
            0
        );
        assert_eq!(image, sentinel, "the slot is untouched at call time");
        drop(hold);
        // The submission was accepted, so the completion carries the error and
        // a caller that waits for it is released.
        assert_eq!(unsafe { rbd_aio_wait_for_complete(completion) }, 0);
        assert_eq!(unsafe { rbd_aio_is_complete(completion) }, 1);
        assert_eq!(
            unsafe { rbd_aio_get_return_value(completion) },
            -libc::EINVAL as isize
        );
        assert!(image.is_null(), "the failure publishes null at completion");
        unsafe { rbd_aio_release(completion) };

        #[cfg(feature = "experimental-write")]
        {
            let mut completion = std::ptr::null_mut();
            assert_eq!(
                unsafe { rbd_aio_create_completion(std::ptr::null_mut(), None, &mut completion,) },
                0
            );
            image = sentinel;
            let hold = hold_dispatch_worker();
            assert_eq!(
                unsafe {
                    rbd_aio_open(
                        std::ptr::null_mut(),
                        c"disk".as_ptr(),
                        &mut image,
                        std::ptr::null(),
                        completion,
                    )
                },
                0
            );
            assert_eq!(image, sentinel, "the slot is untouched at call time");
            drop(hold);
            assert_eq!(unsafe { rbd_aio_wait_for_complete(completion) }, 0);
            assert_eq!(
                unsafe { rbd_aio_get_return_value(completion) },
                -libc::EINVAL as isize
            );
            assert!(image.is_null(), "the failure publishes null at completion");
            unsafe { rbd_aio_release(completion) };
        }
    }
}
