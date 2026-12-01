// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Recoverable provider watch transport; subscriptions belong to ImageUpdates.

#[cfg(test)]
use super::image_updates::UpdateCallback;
use super::image_updates::{ImageUpdates, UpdateAck, UpdateAdmission};
use super::{
    ContextError, NotifyAck, RadosContextPair, Symbols, contain_callback_panic, decode_notification,
};
use rustyrados::diag;
use std::{
    cell::RefCell,
    collections::BTreeMap,
    ffi::{CStr, CString, c_char, c_void},
    ptr,
    sync::{
        Arc, Condvar, Mutex, Weak,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

// Ceph defines this independently of the host errno namespace.
const CEPH_EBLOCKLISTED: i32 = 108;

#[derive(Default)]
struct LifecycleState {
    closing: bool,
    closed: bool,
    close_status: i32,
    loss_status: i32,
    notifications: usize,
    registered: bool,
    recovering: bool,
    recover_again: bool,
    uncertain_unwatch: Option<(u64, i32)>,
}

/// Provider watch entry points are C++-implemented librados calls that
/// allocate, so they are declared `C-unwind`: a provider exception unwinds
/// through these frames in a defined way and terminates at the nearest
/// containment point (doc/adr/0745-rbd-provider-foreign-boundary.md).
type Watch3 = unsafe extern "C-unwind" fn(
    *mut c_void,
    *const c_char,
    *mut u64,
    Option<unsafe extern "C-unwind" fn(*mut c_void, u64, u64, u64, *mut c_void, usize)>,
    Option<unsafe extern "C-unwind" fn(*mut c_void, u64, i32)>,
    u32,
    *mut c_void,
) -> i32;
type Unwatch2 = unsafe extern "C-unwind" fn(*mut c_void, u64) -> i32;
type WatchFlush = unsafe extern "C-unwind" fn(*mut c_void) -> i32;
#[cfg(test)]
type WatchCheck = unsafe extern "C-unwind" fn(*mut c_void, u64) -> i32;

#[derive(Clone, Copy)]
struct UpdateWatchFns {
    watch: Watch3,
    unwatch: Unwatch2,
    flush: WatchFlush,
    #[cfg(test)]
    check: WatchCheck,
    ack: NotifyAck,
}

impl UpdateWatchFns {
    unsafe fn load(symbols: &Symbols) -> Result<Self, ContextError> {
        Ok(Self {
            watch: unsafe { symbols.get(b"rados_watch3\0")? },
            unwatch: unsafe { symbols.get(b"rados_unwatch2\0")? },
            flush: unsafe { symbols.get(b"rados_watch_flush\0")? },
            #[cfg(test)]
            check: unsafe { symbols.get(b"rados_watch_check\0")? },
            ack: unsafe { symbols.get(b"rados_notify_ack\0")? },
        })
    }
}

/// A provider registration borrowing one stable image-local subscription state.
pub(crate) struct UpdateWatch {
    object: CString,
    io: *mut c_void,
    cluster: *mut c_void,
    cookie: AtomicU64,
    fns: UpdateWatchFns,
    destroy: super::Destroy,
    token: usize,
    updates: Arc<ImageUpdates>,
    lifecycle: Mutex<LifecycleState>,
    lifecycle_done: Condvar,
}
// Private provider handles are immutable outside serialized transport actions;
// callbacks and notification completions own the registration through Arc.
unsafe impl Send for UpdateWatch {}
unsafe impl Sync for UpdateWatch {}
impl std::fmt::Debug for UpdateWatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdateWatch")
            .field("token", &self.token)
            .field("cookie", &self.cookie())
            .field("loss_status", &self.loss_status())
            .finish_non_exhaustive()
    }
}
thread_local! {
    static DISPATCH_TOKENS: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
}

/// Pops this thread's dispatch marker on return and on unwinding, so a
/// contained panic or a provider exception cannot leave the marker behind and
/// make a later teardown on the same provider thread refuse to close.
struct DispatchMarker(usize);
impl DispatchMarker {
    fn enter(token: usize) -> Self {
        DISPATCH_TOKENS.with(|tokens| tokens.borrow_mut().push(token));
        Self(token)
    }
}
impl Drop for DispatchMarker {
    fn drop(&mut self) {
        DISPATCH_TOKENS.with(|tokens| {
            let popped = tokens.borrow_mut().pop();
            debug_assert_eq!(popped, Some(self.0));
        });
    }
}

/// Releases one in-flight notification count on return and on unwinding: a
/// provider exception inside the ACK must not leave close waiting forever for
/// a notification that will never be answered.
struct NotifyCount<'a>(&'a UpdateWatch);
impl Drop for NotifyCount<'_> {
    fn drop(&mut self) {
        let mut state = self.0.lifecycle.lock().unwrap_or_else(|p| p.into_inner());
        state.notifications -= 1;
        self.0.lifecycle_done.notify_all();
    }
}

/// Owned ACK responsibility keeps its provider context alive through delivery.
pub(super) struct PendingNotify {
    watch: Arc<UpdateWatch>,
    notify_id: u64,
    cookie: u64,
    finished: bool,
}
impl PendingNotify {
    pub(super) fn respond(mut self, response: Option<i32>) {
        self.finish(response);
    }
    pub(super) fn discard(mut self) {
        if !self.finished {
            self.finished = true;
            let mut state = self
                .watch
                .lifecycle
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            state.notifications -= 1;
            self.watch.lifecycle_done.notify_all();
        }
    }
    fn finish(&mut self, response: Option<i32>) {
        if self.finished {
            return;
        }
        // One-shot ownership: a provider exception below must not be retried
        // by Drop during unwinding (a second exception would terminate).
        self.finished = true;
        let _count = NotifyCount(&self.watch);
        self.watch.send_ack(self.notify_id, self.cookie, response);
    }
}
impl Drop for PendingNotify {
    fn drop(&mut self) {
        self.finish(Some(-libc::EIO));
    }
}
impl UpdateWatch {
    fn cookie(&self) -> u64 {
        self.cookie.load(Ordering::Acquire)
    }
    fn in_provider_callback(&self) -> bool {
        DISPATCH_TOKENS.with(|tokens| tokens.borrow().contains(&self.token))
    }
    fn notifications_blocked(&self) -> bool {
        let state = self.lifecycle.lock().unwrap_or_else(|p| p.into_inner());
        let blocked = state.closing || state.closed;
        drop(state);
        blocked || self.updates.notifications_blocked()
    }
    fn queue_update(self: &Arc<Self>, ack: Option<(u64, u64)>) -> Result<UpdateAdmission, i32> {
        let ack = if let Some((notify_id, cookie)) = ack {
            let mut state = self.lifecycle.lock().unwrap_or_else(|p| p.into_inner());
            if state.closing || state.closed {
                drop(state);
                self.send_ack(notify_id, cookie, None);
                return Ok(UpdateAdmission::Blocked);
            }
            state.notifications += 1;
            Some(UpdateAck::Provider(PendingNotify {
                watch: Arc::clone(self),
                notify_id,
                cookie,
                finished: false,
            }))
        } else {
            None
        };
        self.updates.queue_update(ack)
    }
    fn quiesce(self: &Arc<Self>, id: rustyrbd::AsyncRequestId, notify_id: u64, cookie: u64) {
        let mut state = self.lifecycle.lock().unwrap_or_else(|p| p.into_inner());
        if state.closing || state.closed {
            drop(state);
            self.send_ack(notify_id, cookie, None);
            return;
        }
        state.notifications += 1;
        drop(state);
        self.updates.quiesce(
            id,
            UpdateAck::Provider(PendingNotify {
                watch: Arc::clone(self),
                notify_id,
                cookie,
                finished: false,
            }),
        );
    }
    fn send_ack(&self, notify_id: u64, cookie: u64, response: Option<i32>) {
        let response = response.map(rustyrbd::encode_notify_response);
        let status = unsafe {
            (self.fns.ack)(
                self.io,
                self.object.as_ptr(),
                notify_id,
                cookie,
                response
                    .as_ref()
                    .map_or(ptr::null(), |bytes| bytes.as_ptr().cast()),
                response.as_ref().map_or(0, |_| 10),
            )
        };
        if status != 0 {
            diag!(
                "WARNING RBD provider notify ACK submission failed (status={status}, cookie={cookie}, notify_id={notify_id}, object={:?})",
                self.object
            );
        }
    }
    #[cfg(test)]
    fn check(self: &Arc<Self>) -> i32 {
        let state = self.lifecycle.lock().unwrap_or_else(|p| p.into_inner());
        if state.closed {
            return if state.close_status != 0 {
                state.close_status
            } else {
                -libc::ESHUTDOWN
            };
        }
        if state.closing {
            return -libc::ESHUTDOWN;
        }
        if state.loss_status != 0 {
            let status = state.loss_status;
            drop(state);
            self.request_recovery();
            return status;
        }
        drop(state);
        let status = unsafe { (self.fns.check)(self.io, self.cookie()) };
        if status < 0 {
            self.mark_loss(status, "watch_check");
            self.request_recovery();
        }
        status
    }
    pub fn loss_status(&self) -> i32 {
        self.lifecycle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .loss_status
    }
    fn mark_loss(&self, error: i32, source: &str) {
        let mut state = self.lifecycle.lock().unwrap_or_else(|p| p.into_inner());
        if state.recovering {
            state.recover_again = true;
        }
        if state.loss_status == 0 {
            state.loss_status = if error == 0 { -libc::ENOTCONN } else { error };
            let status = state.loss_status;
            drop(state);
            diag!(
                "WARNING RBD provider watch failure (source={source}, status={status}, cookie={}, object={:?})",
                self.cookie(),
                self.object
            );
        }
    }
    fn activate_registration(self: &Arc<Self>) {
        self.lifecycle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .registered = true;
        // A successful initial WATCH completes open even when a callback
        // already requested recovery. Do not wait for recovery or reinterpret
        // that successful registration as a failed initial operation.
        self.request_recovery();
    }

    fn request_recovery(self: &Arc<Self>) {
        {
            let mut state = self.lifecycle.lock().unwrap_or_else(|p| p.into_inner());
            if !state.registered
                || state.closing
                || state.closed
                || state.recovering
                || state.loss_status == 0
            {
                return;
            }
            state.recovering = true;
            state.recover_again = false;
        }
        // Recovery uses blocking provider calls outside its callback threads.
        // No worker exists while healthy; this owner pins the ioctx until close
        // has observed recovery completion. Local subscriptions never move.
        let owner = RecoveryOwner(Arc::clone(self));
        if let Err(error) = std::thread::Builder::new()
            .name("rustyrbd-watch-recovery".into())
            .spawn(move || owner.run())
        {
            diag!("WARNING RBD provider watch recovery could not start ({error})");
        }
    }

    fn recover(&self) {
        loop {
            let old_cookie = {
                let state = self.lifecycle.lock().unwrap_or_else(|p| p.into_inner());
                if state.closing || state.closed {
                    return;
                }
                self.cookie.swap(0, Ordering::AcqRel)
            };
            let unwatch = if old_cookie == 0 {
                0
            } else {
                unsafe { (self.fns.unwatch)(self.io, old_cookie) }
            };
            if unwatch < 0 && unwatch != -libc::ENOTCONN {
                let mut state = self.lifecycle.lock().unwrap_or_else(|p| p.into_inner());
                // Classic retires its local registration even on remote errors,
                // but a provider can reject before admitting cancellation. The
                // C result alone cannot prove which happened. Preserve existing
                // conservative cleanup ownership across replacement cookies.
                state.uncertain_unwatch.get_or_insert((old_cookie, unwatch));
            }
            if unwatch == -CEPH_EBLOCKLISTED {
                let mut state = self.lifecycle.lock().unwrap_or_else(|p| p.into_inner());
                self.complete_recovery(&mut state, unwatch, false);
                return;
            }
            if unwatch < 0 {
                diag!(
                    "WARNING RBD provider rewatch unwatch failed (status={unwatch}, cookie={old_cookie}, object={:?})",
                    self.object
                );
            }
            {
                let mut state = self.lifecycle.lock().unwrap_or_else(|p| p.into_inner());
                if state.closing || state.closed {
                    return;
                }
                // Errors arriving DURING the following registration require
                // another recovery even if that registration itself succeeds.
                state.recover_again = false;
            }
            let mut cookie = 0;
            let mut status = unsafe {
                (self.fns.watch)(
                    self.io,
                    self.object.as_ptr(),
                    &mut cookie,
                    Some(notified),
                    Some(watch_error),
                    0,
                    self.token as *mut c_void,
                )
            };
            if status == 0 && cookie == 0 {
                status = -libc::EIO;
            }
            let mut state = self.lifecycle.lock().unwrap_or_else(|p| p.into_inner());
            if status == 0 {
                self.cookie.store(cookie, Ordering::Release);
            } else {
                state.loss_status = status;
                diag!(
                    "WARNING RBD provider rewatch registration failed (status={status}, object={:?})",
                    self.object
                );
            }
            if state.closing || state.closed {
                return;
            }
            let retry = state.recover_again;
            if status == 0 && !retry {
                self.complete_recovery(&mut state, 0, true);
                return;
            }
            if status == -libc::ENOENT || status == -CEPH_EBLOCKLISTED {
                self.complete_recovery(&mut state, status, false);
                return;
            }
            // Each iteration follows a completed provider unwatch/register
            // action or a delivered error, with no fabricated retry deadline.
        }
    }

    fn complete_recovery(&self, state: &mut LifecycleState, status: i32, registered: bool) {
        state.loss_status = status;
        state.registered = registered;
        if !state.closing && !state.closed {
            // Invalidate the stable image state even for terminal failures.
            // This synthetic event carries no old/new-cookie notify ACK.
            if let Err(error) = self.updates.queue_update(None) {
                diag!("WARNING RBD rewatch local update admission failed ({error})");
            }
        }
    }

    fn wait_notifications(&self) {
        let mut state = self.lifecycle.lock().unwrap_or_else(|p| p.into_inner());
        while state.notifications != 0 {
            state = self
                .lifecycle_done
                .wait(state)
                .unwrap_or_else(|p| p.into_inner());
        }
    }
    pub fn close(&self) -> i32 {
        {
            let mut state = self.lifecycle.lock().unwrap_or_else(|p| p.into_inner());
            if state.closed {
                return state.close_status;
            }
            if self.in_provider_callback()
                || (self.updates.is_dispatching_callback() && state.notifications != 0)
            {
                return -libc::EDEADLK;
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
            self.lifecycle_done.notify_all();
            while state.recovering {
                state = self
                    .lifecycle_done
                    .wait(state)
                    .unwrap_or_else(|p| p.into_inner());
            }
        }
        self.wait_notifications();
        let cookie = self.cookie.swap(0, Ordering::AcqRel);
        let unwatch = if cookie == 0 {
            0
        } else {
            unsafe { (self.fns.unwatch)(self.io, cookie) }
        };
        let effective = if unwatch == -libc::ENOTCONN {
            0
        } else {
            unwatch
        };
        let flush = unsafe { (self.fns.flush)(self.cluster) };
        registry()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.token);
        let uncertain = self
            .lifecycle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .uncertain_unwatch;
        let status = if let Some((_, error)) = uncertain {
            error
        } else if effective != 0 {
            effective
        } else {
            flush
        };
        if status == 0 {
            unsafe { (self.destroy)(self.io) };
        } else {
            retire_ioctx(self.io);
            diag!(
                "WARNING RBD provider watch cleanup failed (unwatch={unwatch}, flush={flush}, prior_unwatch={uncertain:?}); retaining ioctx"
            );
        }
        let mut state = self.lifecycle.lock().unwrap_or_else(|p| p.into_inner());
        state.closed = true;
        state.close_status = status;
        self.lifecycle_done.notify_all();
        status
    }
    fn abandon_on_provider_thread(&self) {
        let mut state = self.lifecycle.lock().unwrap_or_else(|p| p.into_inner());
        if state.closed {
            return;
        }
        state.closed = true;
        state.closing = false;
        state.close_status = -libc::EIO;
        self.lifecycle_done.notify_all();
        drop(state);
        registry()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.token);
        retire_ioctx(self.io);
        diag!("WARNING RBD provider watch dropped on its callback thread; retaining ioctx");
    }
    #[cfg(test)]
    fn register(&self, cb: UpdateCallback, arg: *mut c_void) -> Result<u64, i32> {
        self.updates.register(cb, arg)
    }
    #[cfg(test)]
    fn unregister(&self, handle: u64) -> i32 {
        self.updates.unregister(handle)
    }
    #[cfg(test)]
    fn count(&self) -> usize {
        self.updates.count()
    }
    #[cfg(test)]
    fn bind_owner(&self, owner: usize) {
        self.updates.bind_owner(owner)
    }
    #[cfg(test)]
    fn dispatching_owner(owner: usize) -> bool {
        ImageUpdates::dispatching_owner(owner)
    }
    #[cfg(test)]
    fn dispatch(self: &Arc<Self>) {
        self.updates.dispatch()
    }
    #[cfg(test)]
    fn flush(&self) {
        self.updates.flush()
    }
    #[cfg(test)]
    fn take_callbacks(&self) {
        self.updates.detach_for_test()
    }
}
// A detached recovery worker owns its whole provider action, including close
// handoff on panic or thread-spawn failure. The image owner waits on this pin.
struct RecoveryOwner(Arc<UpdateWatch>);
impl RecoveryOwner {
    fn run(self) {
        self.0.recover();
    }
}
impl Drop for RecoveryOwner {
    fn drop(&mut self) {
        let mut state = self.0.lifecycle.lock().unwrap_or_else(|p| p.into_inner());
        if std::thread::panicking() {
            state.loss_status = -libc::EIO;
            state.recover_again = false;
            diag!("WARNING RBD provider watch recovery worker panicked");
        }
        let again = state.recover_again;
        state.recovering = false;
        self.0.lifecycle_done.notify_all();
        drop(state);
        if again {
            // An error may arrive after the final stage published health but
            // before this worker releases its close pin. Do not lose that edge.
            self.0.request_recovery();
        }
    }
}

impl Drop for UpdateWatch {
    fn drop(&mut self) {
        if self.in_provider_callback() {
            self.abandon_on_provider_thread();
            return;
        }
        let status = self.close();
        if status != 0 {
            diag!("WARNING RBD provider watch cleanup failed ({status})");
        }
    }
}
static NEXT_TOKEN: AtomicUsize = AtomicUsize::new(1);
type Registry = Mutex<BTreeMap<usize, Weak<UpdateWatch>>>;
fn registry() -> &'static Registry {
    static REGISTRY: Registry = Mutex::new(BTreeMap::new());
    &REGISTRY
}
/// Provider contexts retained after a failed unwatch or callback flush.
fn retired_ioctxs() -> &'static Mutex<Vec<usize>> {
    static RETIRED: Mutex<Vec<usize>> = Mutex::new(Vec::new());
    &RETIRED
}

fn retire_ioctx(io: *mut c_void) {
    retired_ioctxs()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push(io as usize);
}

/// The RADOS notification callback: dispatch to the registered watchers.
///
/// Called from provider C++ frames, so a Rust panic is contained here and the
/// watch is marked lost for recovery; a provider exception from the ACK call
/// is fatal at the runtime's containment point and never becomes a fabricated
/// ACK (doc/adr/0745-rbd-provider-foreign-boundary.md).
unsafe extern "C-unwind" fn notified(
    arg: *mut c_void,
    notify_id: u64,
    cookie: u64,
    _timestamp: u64,
    data: *mut c_void,
    data_len: usize,
) {
    let token = arg as usize;
    let state = registry()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(&token)
        .and_then(Weak::upgrade);
    let Some(state) = state else {
        return;
    };
    // This frame is the single owner of the callback's reference and of the
    // dispatch marker. The marker is declared first so it drops last, after
    // the final retirement: no second Arc may outlive it, or a last reference
    // released after the marker would run the provider close from inside this
    // callback (the self-flush this marker exists to prevent).
    let _marker = DispatchMarker::enter(state.token);
    let retire = RetireCallback(Some(state));
    let state = retire
        .0
        .as_ref()
        .expect("retire guard owns the callback reference");
    let panicked = contain_callback_panic("notification", || unsafe {
        handle_notification(state, notify_id, cookie, data, data_len)
    });
    if panicked {
        state.mark_loss(-libc::EIO, "callback_panic");
        state.request_recovery();
    }
}

/// Test seam: the next provider notification panics inside the contained
/// callback body, proving the containment without a production branch.
#[cfg(test)]
pub(super) static PANIC_IN_NOTIFY: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Dispatch one decoded notification on the trampoline's borrowed reference.
unsafe fn handle_notification(
    state: &Arc<UpdateWatch>,
    notify_id: u64,
    cookie: u64,
    data: *mut c_void,
    data_len: usize,
) {
    #[cfg(test)]
    if PANIC_IN_NOTIFY.swap(false, Ordering::AcqRel) {
        panic!("injected notification callback panic");
    }
    if state.notifications_blocked() {
        // The close gate precedes decoding: even malformed/unknown packets
        // receive the pinned empty ACK and cannot feed the draining strand.
        state.send_ack(notify_id, cookie, None);
    } else {
        match unsafe { decode_notification(data, data_len) } {
            Ok(rustyrbd::HeaderNotify::HeaderUpdate) => {
                match state.queue_update(Some((notify_id, cookie))) {
                    Ok(UpdateAdmission::Queued) => {}
                    // Both close races consume the owned ACK during admission.
                    Ok(UpdateAdmission::Blocked) => {}
                    Err(status) => state.mark_loss(status, "dispatch_admission"),
                }
            }
            Ok(rustyrbd::HeaderNotify::Other(18 | 19)) => {
                let bytes = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), data_len) };
                match rustyrbd::decode_admin_notify(bytes) {
                    Ok(rustyrbd::AdminNotify::Quiesce { id }) => {
                        state.quiesce(id, notify_id, cookie)
                    }
                    Ok(rustyrbd::AdminNotify::Unquiesce { id }) => {
                        state.updates.unquiesce(id);
                        state.send_ack(notify_id, cookie, None);
                    }
                    Err(error) => diag!("WARNING malformed RBD quiesce notification: {error}"),
                    _ => unreachable!("quiesce opcode was decoded above"),
                }
            }
            Ok(_) => state.send_ack(notify_id, cookie, None),
            Err(error) => diag!("WARNING malformed RBD update notification: {error}"),
        }
    }
}

/// Retires the callback's provider reference on return and on unwinding.
struct RetireCallback(Option<Arc<UpdateWatch>>);
impl Drop for RetireCallback {
    fn drop(&mut self) {
        if let Some(state) = self.0.take() {
            retire_callback(state);
        }
    }
}

fn retire_callback(state: Arc<UpdateWatch>) {
    if Arc::strong_count(&state) == 1 {
        let cleanup = Arc::clone(&state);
        let _ = std::thread::Builder::new()
            .name("rustyrbd-update-watch-cleanup".into())
            .spawn(move || {
                let status = cleanup.close();
                if status != 0 {
                    diag!("WARNING RBD update watch cleanup failed ({status})");
                }
            });
    }
    drop(state);
}

unsafe extern "C-unwind" fn watch_error(arg: *mut c_void, _cookie: u64, error: i32) {
    let token = arg as usize;
    let state = registry()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(&token)
        .and_then(Weak::upgrade);
    let Some(state) = state else {
        return;
    };
    // Same single ownership as the notification trampoline: marker first, the
    // one Arc moved into the retirement guard, no clone into the body.
    let _marker = DispatchMarker::enter(state.token);
    let retire = RetireCallback(Some(state));
    let state = retire
        .0
        .as_ref()
        .expect("retire guard owns the callback reference");
    let panicked = contain_callback_panic("watch_error", || handle_watch_error(state, error));
    if panicked {
        state.mark_loss(error, "callback_panic");
        state.request_recovery();
    }
}

fn handle_watch_error(state: &Arc<UpdateWatch>, error: i32) {
    state.mark_loss(error, "watch_error");
    state.request_recovery();
}

fn register_remote_watch(
    state: &Arc<UpdateWatch>,
    fns: &UpdateWatchFns,
    io: *mut c_void,
    object: &CStr,
    token: usize,
) -> Result<u64, ContextError> {
    // Publish the weak state before registration. The provider may deliver a
    // notification or an error synchronously from rados_watch3().
    registry()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(token, Arc::downgrade(state));
    let mut cookie = 0;
    let status = unsafe {
        (fns.watch)(
            io,
            object.as_ptr(),
            &mut cookie,
            Some(notified),
            Some(watch_error),
            0,
            token as *mut c_void,
        )
    };
    if status != 0 {
        {
            let mut lifecycle = state.lifecycle.lock().unwrap_or_else(|p| p.into_inner());
            lifecycle.closing = true;
        }
        // Registration-time notifications may already own queued ACK jobs.
        // A provider callback flush alone no longer fences that owned strand.
        state.wait_notifications();
        registry()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&token);
        let flush_status = unsafe { (fns.flush)(state.cluster) };
        if flush_status == 0 {
            unsafe { (state.destroy)(io) };
        } else {
            retire_ioctx(io);
        }
        let mut lifecycle = state.lifecycle.lock().unwrap_or_else(|p| p.into_inner());
        lifecycle.closing = false;
        lifecycle.closed = true;
        lifecycle.close_status = status;
        state.lifecycle_done.notify_all();
        return Err(ContextError::Remote(status));
    }
    state.cookie.store(cookie, Ordering::Release);
    Ok(cookie)
}

impl RadosContextPair {
    /// Register an update-watch on the image head object for one image ID.
    /// The returned owner keeps its own ioctx and provider library until drop.
    pub(crate) fn watch_update_header(
        &self,
        image_id: &[u8],
        updates: Arc<ImageUpdates>,
    ) -> Result<Arc<UpdateWatch>, ContextError> {
        if image_id.is_empty() {
            return Err(ContextError::InvalidInput);
        }
        let mut object = b"rbd_header.".to_vec();
        object.extend_from_slice(image_id);
        let object = CString::new(object).map_err(|_| ContextError::InvalidInput)?;
        let fns = unsafe { UpdateWatchFns::load(&self.symbols) }?;
        let cluster = unsafe { (self.owner.fns.get_cluster)(self.owner.metadata) };
        if cluster.is_null() {
            return Err(ContextError::InvalidInput);
        }
        let namespace = CString::new(self.owner.namespace.as_slice())
            .map_err(|_| ContextError::InvalidNamespace)?;
        let token = NEXT_TOKEN
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                current.checked_add(1)
            })
            .map_err(|_| ContextError::InvalidInput)?;
        let mut io = ptr::null_mut();
        let created = unsafe { (self.owner.fns.create2)(cluster, self.owner.pool, &mut io) };
        if created != 0 || io.is_null() {
            if !io.is_null() {
                unsafe { (self.owner.fns.destroy)(io) };
            }
            return Err(if created < 0 {
                ContextError::Remote(created)
            } else {
                ContextError::InvalidInput
            });
        }
        unsafe { (self.owner.fns.set_namespace)(io, namespace.as_ptr()) };
        let state = Arc::new(UpdateWatch {
            object: object.clone(),
            io,
            cluster,
            cookie: AtomicU64::new(0),
            fns,
            destroy: self.owner.fns.destroy,
            token,
            updates,
            lifecycle: Mutex::new(LifecycleState::default()),
            lifecycle_done: Condvar::new(),
        });
        register_remote_watch(&state, &fns, io, &object, token)?;
        state.activate_registration();
        Ok(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use deadline::testkit::recv;
    use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};

    static TEST_TOKEN: AtomicUsize = AtomicUsize::new(1_000_000);
    static NOTIFIED_RETURNED: AtomicBool = AtomicBool::new(false);

    struct DrainOnDrop<'a>(&'a Arc<UpdateWatch>);
    impl Drop for DrainOnDrop<'_> {
        fn drop(&mut self) {
            self.0.updates.close();
            self.0.close();
        }
    }

    fn receive<T>(receiver: &std::sync::mpsc::Receiver<T>, seconds: u64, operation: &str) -> T {
        recv(
            receiver,
            operation,
            std::time::Duration::from_secs(seconds),
            "update-watch test",
        )
    }

    unsafe extern "C-unwind" fn noop_watch(
        _io: *mut c_void,
        _object: *const c_char,
        _cookie: *mut u64,
        _notify: Option<
            unsafe extern "C-unwind" fn(*mut c_void, u64, u64, u64, *mut c_void, usize),
        >,
        _error: Option<unsafe extern "C-unwind" fn(*mut c_void, u64, i32)>,
        _timeout: u32,
        _arg: *mut c_void,
    ) -> i32 {
        0
    }

    unsafe extern "C-unwind" fn noop_unwatch(_io: *mut c_void, _cookie: u64) -> i32 {
        0
    }

    unsafe extern "C-unwind" fn noop_flush(_cluster: *mut c_void) -> i32 {
        0
    }

    unsafe extern "C-unwind" fn blocking_flush(_cluster: *mut c_void) -> i32 {
        while !NOTIFIED_RETURNED.load(Ordering::Acquire) {
            std::thread::yield_now();
        }
        0
    }

    unsafe extern "C-unwind" fn healthy_check(_io: *mut c_void, _cookie: u64) -> i32 {
        1
    }

    unsafe extern "C-unwind" fn failing_check(_io: *mut c_void, _cookie: u64) -> i32 {
        -libc::ENOTCONN
    }

    unsafe extern "C-unwind" fn noop_ack(
        _: *mut c_void,
        _: *const c_char,
        _: u64,
        _: u64,
        _: *const c_char,
        _: i32,
    ) -> i32 {
        0
    }

    fn test_fns() -> UpdateWatchFns {
        UpdateWatchFns {
            watch: noop_watch,
            unwatch: noop_unwatch,
            flush: noop_flush,
            check: healthy_check,
            ack: noop_ack,
        }
    }

    fn test_watch(fns: UpdateWatchFns) -> Arc<UpdateWatch> {
        Arc::new(UpdateWatch {
            object: CString::new("rbd_header.image1").unwrap(),
            io: ptr::dangling_mut::<c_void>(),
            cluster: 2usize as *mut c_void,
            cookie: AtomicU64::new(23),
            fns,
            destroy: noop_destroy,
            token: TEST_TOKEN.fetch_add(1, Ordering::Relaxed),
            updates: ImageUpdates::new(0).unwrap(),
            lifecycle: Mutex::new(LifecycleState::default()),
            lifecycle_done: Condvar::new(),
        })
    }

    unsafe extern "C" fn noop_destroy(_io: *mut c_void) {}

    struct RecoveryProbe {
        watches: AtomicUsize,
        unwatched: Mutex<Vec<u64>>,
        results: Mutex<std::collections::VecDeque<i32>>,
        unwatch_status: AtomicI32,
        unwatch_entered: Option<std::sync::mpsc::Sender<()>>,
        unwatch_release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        error_during_watch: AtomicBool,
        watch_entered: Option<std::sync::mpsc::Sender<()>>,
        watch_release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        callbacks: AtomicUsize,
        acks: AtomicUsize,
        destroyed: AtomicBool,
    }
    impl RecoveryProbe {
        fn new() -> Self {
            Self {
                watches: AtomicUsize::new(0),
                unwatched: Mutex::new(Vec::new()),
                results: Mutex::new(std::collections::VecDeque::new()),
                unwatch_status: AtomicI32::new(0),
                unwatch_entered: None,
                unwatch_release: Mutex::new(None),
                error_during_watch: AtomicBool::new(false),
                watch_entered: None,
                watch_release: Mutex::new(None),
                callbacks: AtomicUsize::new(0),
                acks: AtomicUsize::new(0),
                destroyed: AtomicBool::new(false),
            }
        }
    }
    unsafe extern "C-unwind" fn recovery_watch(
        io: *mut c_void,
        _: *const c_char,
        cookie: *mut u64,
        _: Option<unsafe extern "C-unwind" fn(*mut c_void, u64, u64, u64, *mut c_void, usize)>,
        error: Option<unsafe extern "C-unwind" fn(*mut c_void, u64, i32)>,
        _: u32,
        arg: *mut c_void,
    ) -> i32 {
        let probe = unsafe { &*io.cast::<RecoveryProbe>() };
        let count = probe.watches.fetch_add(1, Ordering::SeqCst) + 1;
        if let Some(entered) = &probe.watch_entered {
            entered.send(()).unwrap();
        }
        if let Some(release) = probe.watch_release.lock().unwrap().take() {
            receive(&release, 5, "rewatch provider release");
        }
        let status = probe.results.lock().unwrap().pop_front().unwrap_or(0);
        if status == 0 {
            unsafe { *cookie = 100 + count as u64 };
            if probe.error_during_watch.swap(false, Ordering::AcqRel) {
                unsafe { error.unwrap()(arg, 23, -libc::ENOTCONN) };
            }
        }
        status
    }
    unsafe extern "C-unwind" fn recovery_unwatch(io: *mut c_void, cookie: u64) -> i32 {
        let probe = unsafe { &*io.cast::<RecoveryProbe>() };
        probe.unwatched.lock().unwrap().push(cookie);
        if let Some(entered) = &probe.unwatch_entered {
            entered.send(()).unwrap();
        }
        if let Some(release) = probe.unwatch_release.lock().unwrap().take() {
            receive(&release, 5, "rewatch unwatch provider release");
        }
        probe.unwatch_status.load(Ordering::Acquire)
    }
    unsafe extern "C" fn recovery_destroy(io: *mut c_void) {
        let probe = unsafe { &*io.cast::<RecoveryProbe>() };
        assert!(!probe.destroyed.swap(true, Ordering::AcqRel));
    }
    unsafe extern "C" fn recovery_callback(arg: *mut c_void) {
        let probe = unsafe { &*arg.cast::<RecoveryProbe>() };
        probe.callbacks.fetch_add(1, Ordering::SeqCst);
    }
    unsafe extern "C-unwind" fn recovery_ack(
        io: *mut c_void,
        _: *const c_char,
        _: u64,
        _: u64,
        _: *const c_char,
        _: i32,
    ) -> i32 {
        let probe = unsafe { &*io.cast::<RecoveryProbe>() };
        probe.acks.fetch_add(1, Ordering::SeqCst);
        0
    }
    fn recovering_test_watch(probe: &RecoveryProbe) -> Arc<UpdateWatch> {
        let mut watch = test_watch(UpdateWatchFns {
            watch: recovery_watch,
            unwatch: recovery_unwatch,
            ack: recovery_ack,
            ..test_fns()
        });
        let owned = Arc::get_mut(&mut watch).unwrap();
        owned.io = ptr::from_ref(probe).cast_mut().cast();
        owned.destroy = recovery_destroy;
        owned.lifecycle.get_mut().unwrap().registered = true;
        registry()
            .lock()
            .unwrap()
            .insert(watch.token, Arc::downgrade(&watch));
        watch
    }
    fn await_recovery(watch: &UpdateWatch) {
        let state = watch.lifecycle.lock().unwrap();
        let (_state, timeout) = watch
            .lifecycle_done
            .wait_timeout_while(state, std::time::Duration::from_secs(5), |state| {
                state.recovering
            })
            .unwrap();
        if timeout.timed_out() {
            rustyrados::diag!("WARNING TIMEOUT provider rewatch exceeded 5s (recovery test)");
            panic!("provider rewatch did not finish");
        }
    }

    unsafe extern "C-unwind" fn initial_watch_with_error(
        _: *mut c_void,
        _: *const c_char,
        cookie: *mut u64,
        _: Option<unsafe extern "C-unwind" fn(*mut c_void, u64, u64, u64, *mut c_void, usize)>,
        error: Option<unsafe extern "C-unwind" fn(*mut c_void, u64, i32)>,
        _: u32,
        arg: *mut c_void,
    ) -> i32 {
        unsafe {
            *cookie = 23;
            error.unwrap()(arg, 23, -libc::ENOTCONN);
        }
        0
    }

    #[test]
    fn successful_initial_registration_does_not_wait_for_its_error_recovery() {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let mut probe = Box::new(RecoveryProbe::new());
        probe.watch_entered = Some(entered_tx);
        *probe.watch_release.get_mut().unwrap() = Some(release_rx);
        let watch = recovering_test_watch(&probe);
        let _drain = DrainOnDrop(&watch);
        watch.lifecycle.lock().unwrap().registered = false;
        let initial_fns = UpdateWatchFns {
            watch: initial_watch_with_error,
            ..watch.fns
        };
        assert_eq!(
            register_remote_watch(&watch, &initial_fns, watch.io, &watch.object, watch.token)
                .unwrap(),
            23
        );
        assert_eq!(probe.watches.load(Ordering::Acquire), 0);
        watch.activate_registration();
        receive(&entered_rx, 5, "initial-error recovery registration");
        assert!(watch.lifecycle.lock().unwrap().recovering);
        release_tx.send(()).unwrap();
        await_recovery(&watch);
        assert_eq!(watch.cookie(), 101);
        assert_eq!(*probe.unwatched.lock().unwrap(), [23]);
        assert_eq!(watch.loss_status(), 0);
    }

    #[test]
    fn failed_old_unwatch_is_not_forgotten_after_recovery_or_terminal_failure() {
        for error in [-libc::EIO, -CEPH_EBLOCKLISTED] {
            let probe = Box::new(RecoveryProbe::new());
            probe.unwatch_status.store(error, Ordering::Release);
            let watch = recovering_test_watch(&probe);
            let _drain = DrainOnDrop(&watch);
            handle_watch_error(&watch, -libc::ENOTCONN);
            await_recovery(&watch);
            probe.unwatch_status.store(0, Ordering::Release);
            assert_eq!(watch.close(), error);
            assert!(!probe.destroyed.load(Ordering::Acquire));
        }
    }

    #[test]
    fn watch_recovery_keeps_subscription_and_synthesizes_one_update_without_ack() {
        let probe = Box::new(RecoveryProbe::new());
        let watch = recovering_test_watch(&probe);
        let _drain = DrainOnDrop(&watch);
        let handle = watch
            .register(
                recovery_callback,
                ptr::from_ref(probe.as_ref()).cast_mut().cast(),
            )
            .unwrap();
        handle_watch_error(&watch, -libc::ETIMEDOUT);
        await_recovery(&watch);
        watch.flush();
        assert_eq!(watch.cookie(), 101);
        assert_eq!(watch.loss_status(), 0);
        assert!(watch.check() > 0);
        assert_eq!(*probe.unwatched.lock().unwrap(), [23]);
        assert_eq!(watch.updates.generation(), 1);
        assert_eq!(probe.callbacks.load(Ordering::SeqCst), 1);
        assert_eq!(probe.acks.load(Ordering::SeqCst), 0);
        assert_eq!(watch.unregister(handle), 0);
    }

    #[test]
    fn rewatch_repeats_completed_transient_failures_and_errors_during_registration() {
        for callback_error in [false, true] {
            let probe = Box::new(RecoveryProbe::new());
            if callback_error {
                probe.error_during_watch.store(true, Ordering::Release);
            } else {
                probe.results.lock().unwrap().push_back(-libc::EIO);
            }
            let watch = recovering_test_watch(&probe);
            let _drain = DrainOnDrop(&watch);
            handle_watch_error(&watch, -libc::ENOTCONN);
            await_recovery(&watch);
            watch.flush();
            assert_eq!(probe.watches.load(Ordering::SeqCst), 2);
            assert_eq!(watch.cookie(), 102);
            assert_eq!(watch.loss_status(), 0);
            assert_eq!(watch.updates.generation(), 1);
            let expected = if callback_error {
                vec![23, 101]
            } else {
                vec![23]
            };
            assert_eq!(*probe.unwatched.lock().unwrap(), expected);
        }
    }

    #[test]
    fn terminal_rewatch_failures_keep_local_subscriptions_and_stop_registration() {
        for (unwatch_error, registration_error) in [
            (0, -libc::ENOENT),
            (0, -CEPH_EBLOCKLISTED),
            (-CEPH_EBLOCKLISTED, 0),
        ] {
            let probe = Box::new(RecoveryProbe::new());
            probe.unwatch_status.store(unwatch_error, Ordering::Release);
            probe.results.lock().unwrap().push_back(registration_error);
            let watch = recovering_test_watch(&probe);
            let _drain = DrainOnDrop(&watch);
            let handle = watch.register(noop_callback, ptr::null_mut()).unwrap();
            handle_watch_error(&watch, -CEPH_EBLOCKLISTED);
            await_recovery(&watch);
            watch.flush();
            let expected = if unwatch_error == 0 {
                registration_error
            } else {
                unwatch_error
            };
            assert_eq!(watch.check(), expected);
            assert_eq!(watch.cookie(), 0);
            assert_eq!(
                probe.watches.load(Ordering::SeqCst),
                usize::from(unwatch_error == 0)
            );
            assert_eq!(watch.updates.generation(), 1);
            assert_eq!(watch.count(), 1);
            assert_eq!(watch.unregister(handle), 0);
        }
    }

    #[test]
    fn close_during_failed_old_unwatch_preserves_uncertain_context_and_error() {
        for error in [-libc::EIO, -CEPH_EBLOCKLISTED] {
            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let mut probe = Box::new(RecoveryProbe::new());
            probe.unwatch_entered = Some(entered_tx);
            *probe.unwatch_release.get_mut().unwrap() = Some(release_rx);
            probe.unwatch_status.store(error, Ordering::Release);
            let watch = recovering_test_watch(&probe);
            let _drain = DrainOnDrop(&watch);
            handle_watch_error(&watch, -libc::ENOTCONN);
            receive(&entered_rx, 5, "rewatch old unwatch entry");
            let closer = Arc::clone(&watch);
            let (closed_tx, closed_rx) = std::sync::mpsc::channel();
            let thread = std::thread::spawn(move || closed_tx.send(closer.close()).unwrap());
            let state = watch.lifecycle.lock().unwrap();
            let (state, timeout) = watch
                .lifecycle_done
                .wait_timeout_while(state, std::time::Duration::from_secs(5), |state| {
                    !state.closing
                })
                .unwrap();
            if timeout.timed_out() {
                rustyrados::diag!(
                    "WARNING TIMEOUT failed-unwatch close admission exceeded 5s (recovery test)"
                );
                panic!("close did not seal pending old unwatch");
            }
            assert!(state.recovering);
            drop(state);
            assert!(!probe.destroyed.load(Ordering::Acquire));
            release_tx.send(()).unwrap();
            assert_eq!(
                receive(&closed_rx, 5, "failed-unwatch close completion"),
                error
            );
            thread.join().unwrap();
            assert!(!probe.destroyed.load(Ordering::Acquire));
            assert_eq!(probe.watches.load(Ordering::Acquire), 0);
            assert_eq!(*probe.unwatched.lock().unwrap(), [23]);
            assert_eq!(watch.updates.generation(), 0);
        }
    }

    #[test]
    fn close_waits_for_inflight_rewatch_and_unregisters_its_new_cookie() {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let mut probe = Box::new(RecoveryProbe::new());
        probe.watch_entered = Some(entered_tx);
        *probe.watch_release.get_mut().unwrap() = Some(release_rx);
        let watch = recovering_test_watch(&probe);
        let _drain = DrainOnDrop(&watch);
        handle_watch_error(&watch, -libc::ENOTCONN);
        receive(&entered_rx, 5, "rewatch registration entry");
        let closer = Arc::clone(&watch);
        let (closed_tx, closed_rx) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || closed_tx.send(closer.close()).unwrap());
        let closing = watch.lifecycle.lock().unwrap();
        let (closing, timeout) = watch
            .lifecycle_done
            .wait_timeout_while(closing, std::time::Duration::from_secs(5), |state| {
                !state.closing
            })
            .unwrap();
        if timeout.timed_out() {
            rustyrados::diag!(
                "WARNING TIMEOUT rewatch close admission exceeded 5s (recovery test)"
            );
            panic!("rewatch close did not start");
        }
        assert!(closing.recovering);
        drop(closing);
        assert!(!probe.destroyed.load(Ordering::Acquire));
        assert!(closed_rx.try_recv().is_err());
        release_tx.send(()).unwrap();
        assert_eq!(receive(&closed_rx, 5, "rewatch close completion"), 0);
        thread.join().unwrap();
        assert_eq!(*probe.unwatched.lock().unwrap(), [23, 101]);
        assert!(probe.destroyed.load(Ordering::Acquire));
        assert_eq!(probe.watches.load(Ordering::SeqCst), 1);
        assert_eq!(watch.updates.generation(), 0);
    }

    struct NotificationProbe {
        calls: AtomicUsize,
        thread: Mutex<Option<std::thread::ThreadId>>,
        replies: Mutex<Vec<(usize, i32)>>,
    }

    unsafe extern "C" fn count_update(arg: *mut c_void) {
        let probe = unsafe { &*arg.cast::<NotificationProbe>() };
        probe.calls.fetch_add(1, Ordering::SeqCst);
        *probe.thread.lock().unwrap() = Some(std::thread::current().id());
    }

    unsafe extern "C-unwind" fn record_update_ack(
        io: *mut c_void,
        _: *const c_char,
        _: u64,
        _: u64,
        payload: *const c_char,
        length: i32,
    ) -> i32 {
        let probe = unsafe { &*io.cast::<NotificationProbe>() };
        if length == 10 {
            assert_eq!(
                unsafe { std::slice::from_raw_parts(payload.cast::<u8>(), 10) },
                rustyrbd::encode_notify_response(0).as_slice()
            );
        } else {
            assert_eq!(length, 0);
        }
        probe
            .replies
            .lock()
            .unwrap()
            .push((probe.calls.load(Ordering::SeqCst), length));
        0
    }

    struct MalformedDropProbe {
        callback_thread: Mutex<Option<std::thread::ThreadId>>,
        wrong_thread: AtomicBool,
        finished: std::sync::mpsc::Sender<()>,
    }

    unsafe extern "C-unwind" fn probe_malformed_flush(cluster: *mut c_void) -> i32 {
        let probe = unsafe { &*cluster.cast::<MalformedDropProbe>() };
        if *probe.callback_thread.lock().unwrap() == Some(std::thread::current().id()) {
            probe.wrong_thread.store(true, Ordering::SeqCst);
        }
        0
    }

    unsafe extern "C" fn destroy_malformed_probe(io: *mut c_void) {
        let probe = unsafe { Arc::from_raw(io.cast::<MalformedDropProbe>()) };
        let _ = probe.finished.send(());
    }

    #[test]
    fn malformed_and_error_callbacks_with_last_owner_close_off_callback_thread() {
        for error_callback in [false, true] {
            let (finished, receiver) = std::sync::mpsc::channel();
            let probe = Arc::new(MalformedDropProbe {
                callback_thread: Mutex::new(None),
                wrong_thread: AtomicBool::new(false),
                finished,
            });
            let io = Arc::into_raw(Arc::clone(&probe))
                .cast_mut()
                .cast::<c_void>();
            let mut watch = test_watch(UpdateWatchFns {
                flush: probe_malformed_flush,
                ..test_fns()
            });
            {
                let owned = Arc::get_mut(&mut watch).unwrap();
                owned.io = io;
                owned.cluster = io;
                owned.destroy = destroy_malformed_probe;
            }
            // A live registration keeps only a weak reference.
            registry()
                .lock()
                .unwrap()
                .insert(watch.token, Arc::downgrade(&watch));
            let token = watch.token;
            let weak = Arc::downgrade(&watch);
            // Park the body after its registry upgrade: the owner's drop then
            // makes the callback's reference the last one, exactly the race the
            // old owner-close path had to survive.
            // SAFETY: the callback's upgrade is awaited below before this guard
            // is used, so the pointee outlives it even after the owner Arc is
            // dropped; the guard must not be tied to the owner variable.
            let parked = unsafe { &*Arc::as_ptr(&watch) }.lifecycle.lock().unwrap();
            let io_address = io as usize;
            let callback = std::thread::spawn(move || {
                let probe = unsafe { &*(io_address as *const MalformedDropProbe) };
                *probe.callback_thread.lock().unwrap() = Some(std::thread::current().id());
                let mut malformed = [7u8];
                unsafe {
                    if error_callback {
                        watch_error(token as *mut c_void, 23, -libc::ENOTCONN);
                    } else {
                        notified(
                            token as *mut c_void,
                            11,
                            23,
                            0,
                            malformed.as_mut_ptr().cast(),
                            malformed.len(),
                        );
                    }
                }
            });
            // Wait for the trampoline's registry upgrade (the second strong
            // reference), then drop the owner: bounded, no sleep.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while weak.strong_count() < 2 {
                if std::time::Instant::now() >= deadline {
                    deadline::testkit::timeout(
                        "update watch callback upgrade",
                        std::time::Duration::from_secs(5),
                        "callback lifetime",
                    );
                }
                std::hint::spin_loop();
            }
            drop(watch);
            drop(parked);
            recv(
                &receiver,
                "update watch callback cleanup",
                std::time::Duration::from_secs(5),
                "callback lifetime",
            );
            callback.join().unwrap();
            assert!(!probe.wrong_thread.load(Ordering::SeqCst));
        }
    }

    #[test]
    fn only_header_updates_dispatch_and_ack_follows_callback_completion() {
        let probe = Box::new(NotificationProbe {
            calls: AtomicUsize::new(0),
            thread: Mutex::new(None),
            replies: Mutex::new(Vec::new()),
        });
        let argument = ptr::from_ref(&*probe).cast_mut().cast::<c_void>();
        let mut watch = test_watch(UpdateWatchFns {
            ack: record_update_ack,
            ..test_fns()
        });
        Arc::get_mut(&mut watch).unwrap().io = argument;
        registry()
            .lock()
            .unwrap()
            .insert(watch.token, Arc::downgrade(&watch));
        let handle = watch.register(count_update, argument).unwrap();
        let _drain = DrainOnDrop(&watch);
        let mut acquired = vec![7u8, 1, 20, 0, 0, 0];
        acquired.extend_from_slice(&0u32.to_le_bytes());
        acquired.extend_from_slice(&4u64.to_le_bytes());
        acquired.extend_from_slice(&7u64.to_le_bytes());
        unsafe {
            notified(
                watch.token as *mut c_void,
                11,
                23,
                0,
                acquired.as_mut_ptr().cast(),
                acquired.len(),
            )
        };
        assert_eq!(probe.calls.load(Ordering::SeqCst), 0);
        assert_eq!(*probe.replies.lock().unwrap(), [(0, 0)]);
        unsafe { notified(watch.token as *mut c_void, 11, 23, 0, ptr::null_mut(), 0) };
        watch.flush();
        assert_ne!(
            *probe.thread.lock().unwrap(),
            Some(std::thread::current().id())
        );
        assert_eq!(probe.calls.load(Ordering::SeqCst), 1);
        assert_eq!(*probe.replies.lock().unwrap(), [(0, 0), (1, 10)]);
        let mut malformed = [7u8];
        unsafe {
            notified(
                watch.token as *mut c_void,
                11,
                23,
                0,
                malformed.as_mut_ptr().cast(),
                malformed.len(),
            )
        };
        assert_eq!(*probe.replies.lock().unwrap(), [(0, 0), (1, 10)]);
        assert_eq!(watch.unregister(handle), 0);
        registry().lock().unwrap().remove(&watch.token);
    }

    struct BarrierProbe {
        entered: std::sync::mpsc::Sender<()>,
        release: Mutex<std::sync::mpsc::Receiver<()>>,
        calls: AtomicUsize,
        release_failed: AtomicBool,
        replies: Mutex<Vec<(u64, i32, usize)>>,
    }
    unsafe extern "C" fn barrier_callback(arg: *mut c_void) {
        let probe = unsafe { &*arg.cast::<BarrierProbe>() };
        probe.entered.send(()).ok();
        if let Err(error) = probe
            .release
            .lock()
            .unwrap()
            .recv_timeout(std::time::Duration::from_secs(5))
        {
            if matches!(error, std::sync::mpsc::RecvTimeoutError::Timeout) {
                rustyrados::diag!(
                    "WARNING TIMEOUT update barrier release exceeded 5s (empty-subscription ACK test)"
                );
            }
            probe.release_failed.store(true, Ordering::Release);
        }
        probe.calls.fetch_add(1, Ordering::AcqRel);
    }
    unsafe extern "C-unwind" fn barrier_ack(
        io: *mut c_void,
        _: *const c_char,
        id: u64,
        _: u64,
        _: *const c_char,
        length: i32,
    ) -> i32 {
        let probe = unsafe { &*io.cast::<BarrierProbe>() };
        probe
            .replies
            .lock()
            .unwrap()
            .push((id, length, probe.calls.load(Ordering::Acquire)));
        0
    }
    #[test]
    fn empty_subscription_update_ack_waits_for_earlier_accepted_callbacks() {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let probe = Box::new(BarrierProbe {
            entered: entered_tx,
            release: Mutex::new(release_rx),
            calls: AtomicUsize::new(0),
            release_failed: AtomicBool::new(false),
            replies: Mutex::new(Vec::new()),
        });
        let arg = ptr::from_ref(probe.as_ref()).cast_mut().cast();
        let mut watch = test_watch(UpdateWatchFns {
            ack: barrier_ack,
            ..test_fns()
        });
        Arc::get_mut(&mut watch).unwrap().io = arg;
        let _drain = DrainOnDrop(&watch);
        watch.register(barrier_callback, arg).unwrap();
        registry()
            .lock()
            .unwrap()
            .insert(watch.token, Arc::downgrade(&watch));
        unsafe { notified(watch.token as *mut c_void, 11, 23, 0, ptr::null_mut(), 0) };
        receive(&entered_rx, 5, "first update barrier callback");
        watch.take_callbacks();
        unsafe { notified(watch.token as *mut c_void, 12, 23, 0, ptr::null_mut(), 0) };
        assert!(
            probe.replies.lock().unwrap().is_empty(),
            "empty subscription bypassed callback barrier"
        );
        release_tx.send(()).unwrap();
        watch.flush();
        assert!(!probe.release_failed.load(Ordering::Acquire));
        assert_eq!(*probe.replies.lock().unwrap(), [(11, 10, 1), (12, 10, 1)]);
        // While closing, the admission gate precedes decoding. Even malformed
        // input receives an empty ACK without feeding the stopped strand.
        watch.lifecycle.lock().unwrap().closing = true;
        let mut malformed = [7u8];
        unsafe {
            notified(
                watch.token as *mut c_void,
                13,
                23,
                0,
                malformed.as_mut_ptr().cast(),
                malformed.len(),
            )
        };
        watch.lifecycle.lock().unwrap().closing = false;
        assert_eq!(
            *probe.replies.lock().unwrap(),
            [(11, 10, 1), (12, 10, 1), (13, 0, 1)]
        );
    }

    #[test]
    fn handles_start_at_zero_per_image_and_are_never_reused() {
        let watch = test_watch(test_fns());
        let first = watch.register(noop_callback, std::ptr::null_mut()).unwrap();
        assert_eq!(first, 0, "stock librbd starts the per-image counter at 0");
        let second = watch.register(noop_callback, std::ptr::null_mut()).unwrap();
        assert_eq!(second, 1);
        assert_eq!(watch.unregister(first), 0);
        assert_eq!(watch.unregister(first), -libc::ENOENT);
        let third = watch.register(noop_callback, std::ptr::null_mut()).unwrap();
        assert_eq!(third, 2, "a removed handle must not be reissued");
        assert_eq!(watch.unregister(97), -libc::ENOENT);
        assert_eq!(watch.unregister(second), 0);
        assert_eq!(watch.unregister(third), 0);
    }

    unsafe extern "C" fn noop_callback(_arg: *mut c_void) {}

    struct ReentrantState {
        watch: Mutex<Option<Arc<UpdateWatch>>>,
        handle: AtomicU64,
        status: AtomicI32,
        owner_active_after_unwatch: AtomicBool,
    }

    unsafe extern "C" fn reentrant_callback(arg: *mut c_void) {
        let state = unsafe { &*arg.cast::<ReentrantState>() };
        let watch = state
            .watch
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
            .expect("watch owner");
        let status = watch.unregister(state.handle.load(Ordering::Acquire));
        state.status.store(status, Ordering::Release);
        state
            .owner_active_after_unwatch
            .store(UpdateWatch::dispatching_owner(7), Ordering::Release);
    }

    #[test]
    fn callback_can_unwatch_itself_without_deadlocking() {
        let watch = test_watch(test_fns());
        let state = Box::new(ReentrantState {
            watch: Mutex::new(Some(Arc::clone(&watch))),
            handle: AtomicU64::new(0),
            status: AtomicI32::new(0),
            owner_active_after_unwatch: AtomicBool::new(false),
        });
        watch.bind_owner(7);
        let handle = watch
            .register(
                reentrant_callback,
                (&*state as *const ReentrantState).cast_mut().cast(),
            )
            .unwrap();
        state.handle.store(handle, Ordering::Release);
        let _drain = DrainOnDrop(&watch);
        watch.dispatch();
        assert_eq!(state.status.load(Ordering::Acquire), 0);
        assert_eq!(watch.count(), 0);
        assert!(state.owner_active_after_unwatch.load(Ordering::Acquire));
        assert!(!UpdateWatch::dispatching_owner(7));
    }

    struct OtherCallbackProbe {
        watch: Arc<UpdateWatch>,
        target: AtomicU64,
        status: AtomicI32,
        calls: AtomicUsize,
    }

    unsafe extern "C" fn unwatch_other(arg: *mut c_void) {
        let probe = unsafe { &*arg.cast::<OtherCallbackProbe>() };
        probe.status.store(
            probe.watch.unregister(probe.target.load(Ordering::Acquire)),
            Ordering::Release,
        );
    }

    unsafe extern "C" fn other_called(arg: *mut c_void) {
        let probe = unsafe { &*arg.cast::<OtherCallbackProbe>() };
        probe.calls.fetch_add(1, Ordering::AcqRel);
    }

    #[test]
    fn unwatch_of_another_accepted_callback_preserves_registration_on_deadlock_error() {
        let watch = test_watch(test_fns());
        let probe = Box::new(OtherCallbackProbe {
            watch: Arc::clone(&watch),
            target: AtomicU64::new(0),
            status: AtomicI32::new(0),
            calls: AtomicUsize::new(0),
        });
        let arg = ptr::from_ref(probe.as_ref()).cast_mut().cast();
        let first = watch.register(unwatch_other, arg).unwrap();
        let target = watch.register(other_called, arg).unwrap();
        probe.target.store(target, Ordering::Release);
        let _drain = DrainOnDrop(&watch);
        watch.dispatch();
        assert_eq!(probe.status.load(Ordering::Acquire), -libc::EDEADLK);
        assert_eq!(probe.calls.load(Ordering::Acquire), 1);
        assert_eq!(watch.count(), 2);
        assert_eq!(watch.unregister(target), 0);
        assert_eq!(watch.unregister(first), 0);
    }

    struct QueuedCallbackProbe {
        watch: Arc<UpdateWatch>,
        handle: AtomicU64,
        calls: AtomicUsize,
        entered: std::sync::mpsc::Sender<()>,
        result: std::sync::mpsc::Sender<i32>,
        release: Mutex<std::sync::mpsc::Receiver<()>>,
    }

    unsafe extern "C" fn queued_self_unwatch(arg: *mut c_void) {
        let probe = unsafe { &*arg.cast::<QueuedCallbackProbe>() };
        if probe.calls.fetch_add(1, Ordering::AcqRel) == 0 {
            probe.entered.send(()).ok();
            if let Err(error) = probe
                .release
                .lock()
                .unwrap()
                .recv_timeout(std::time::Duration::from_secs(5))
            {
                if matches!(error, std::sync::mpsc::RecvTimeoutError::Timeout) {
                    rustyrados::diag!(
                        "WARNING TIMEOUT queued self-unwatch release exceeded 5s (accepted callback test)"
                    );
                }
                return;
            }
            let status = probe.watch.unregister(probe.handle.load(Ordering::Acquire));
            probe.result.send(status).ok();
        }
    }

    #[test]
    fn self_unwatch_preserves_another_accepted_invocation_until_it_runs() {
        let watch = test_watch(test_fns());
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let probe = Arc::new(QueuedCallbackProbe {
            watch: Arc::clone(&watch),
            handle: AtomicU64::new(0),
            calls: AtomicUsize::new(0),
            entered: entered_tx,
            result: result_tx,
            release: Mutex::new(release_rx),
        });
        let handle = watch
            .register(queued_self_unwatch, Arc::as_ptr(&probe).cast_mut().cast())
            .unwrap();
        probe.handle.store(handle, Ordering::Release);
        let _drain = DrainOnDrop(&watch);
        watch.queue_update(None).unwrap();
        receive(&entered_rx, 5, "first queued update callback");
        watch.queue_update(None).unwrap();
        release_tx.send(()).unwrap();
        watch.flush();
        assert_eq!(
            receive(&result_rx, 5, "queued update unwatch result"),
            -libc::EDEADLK
        );
        assert_eq!(probe.calls.load(Ordering::Acquire), 2);
        assert_eq!(watch.unregister(handle), 0);
    }

    struct DropOwnerState {
        watch: Mutex<Option<Arc<UpdateWatch>>>,
        destroyed: std::sync::mpsc::Sender<()>,
    }

    unsafe extern "C" fn drop_owner_callback(arg: *mut c_void) {
        let state = unsafe { &*arg.cast::<DropOwnerState>() };
        let watch = state
            .watch
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .take();
        drop(watch);
    }

    unsafe extern "C" fn destroyed_drop_owner(io: *mut c_void) {
        let state = unsafe { Arc::from_raw(io.cast::<DropOwnerState>()) };
        state.destroyed.send(()).ok();
    }

    #[test]
    fn dropping_the_last_owner_in_a_callback_defers_provider_flush() {
        NOTIFIED_RETURNED.store(false, Ordering::Release);
        let fns = UpdateWatchFns {
            flush: blocking_flush,
            ..test_fns()
        };
        let mut watch = test_watch(fns);
        let (destroyed_tx, destroyed_rx) = std::sync::mpsc::channel();
        let state = Arc::new(DropOwnerState {
            watch: Mutex::new(None),
            destroyed: destroyed_tx,
        });
        let owned = Arc::get_mut(&mut watch).unwrap();
        owned.io = Arc::into_raw(Arc::clone(&state)).cast_mut().cast();
        owned.destroy = destroyed_drop_owner;
        *state.watch.lock().unwrap() = Some(Arc::clone(&watch));
        let token = watch.token;
        registry()
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .insert(token, Arc::downgrade(&watch));
        watch
            .register(
                drop_owner_callback,
                (&*state as *const DropOwnerState).cast_mut().cast(),
            )
            .unwrap();
        drop(watch);

        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            unsafe {
                notified(token as *mut c_void, 0, 23, 0, std::ptr::null_mut(), 0);
            }
            NOTIFIED_RETURNED.store(true, Ordering::Release);
            done_tx.send(()).ok();
        });
        receive(&done_rx, 3, "provider notification return");
        receive(&destroyed_rx, 5, "last-owner update strand drain");
    }

    struct RegistrationFailureProbe {
        acked: AtomicBool,
        destroyed: AtomicBool,
        early_destroy: AtomicBool,
    }
    unsafe extern "C-unwind" fn notify_then_reject_watch(
        _: *mut c_void,
        _: *const c_char,
        _: *mut u64,
        notify: Option<unsafe extern "C-unwind" fn(*mut c_void, u64, u64, u64, *mut c_void, usize)>,
        _: Option<unsafe extern "C-unwind" fn(*mut c_void, u64, i32)>,
        _: u32,
        arg: *mut c_void,
    ) -> i32 {
        if let Some(notify) = notify {
            unsafe { notify(arg, 11, 23, 0, ptr::null_mut(), 0) };
        }
        -libc::EIO
    }
    unsafe extern "C-unwind" fn registration_failure_ack(
        io: *mut c_void,
        _: *const c_char,
        _: u64,
        _: u64,
        _: *const c_char,
        len: i32,
    ) -> i32 {
        let probe = unsafe { &*io.cast::<RegistrationFailureProbe>() };
        probe.acked.store(len == 10, Ordering::Release);
        0
    }
    unsafe extern "C" fn registration_failure_destroy(io: *mut c_void) {
        let probe = unsafe { &*io.cast::<RegistrationFailureProbe>() };
        probe
            .early_destroy
            .store(!probe.acked.load(Ordering::Acquire), Ordering::Release);
        probe.destroyed.store(true, Ordering::Release);
    }
    #[test]
    fn failed_registration_drains_queued_ack_before_destroying_ioctx() {
        let probe = Box::new(RegistrationFailureProbe {
            acked: AtomicBool::new(false),
            destroyed: AtomicBool::new(false),
            early_destroy: AtomicBool::new(false),
        });
        let mut watch = test_watch(UpdateWatchFns {
            watch: notify_then_reject_watch,
            ack: registration_failure_ack,
            ..test_fns()
        });
        let owned = Arc::get_mut(&mut watch).unwrap();
        owned.io = ptr::from_ref(probe.as_ref()).cast_mut().cast();
        owned.destroy = registration_failure_destroy;
        let _drain = DrainOnDrop(&watch);
        let result =
            register_remote_watch(&watch, &watch.fns, watch.io, &watch.object, watch.token);
        assert!(matches!(result, Err(ContextError::Remote(status)) if status == -libc::EIO));
        assert!(probe.acked.load(Ordering::Acquire));
        assert!(probe.destroyed.load(Ordering::Acquire));
        assert!(!probe.early_destroy.load(Ordering::Acquire));
    }

    unsafe extern "C-unwind" fn registration_watch(
        _io: *mut c_void,
        _object: *const c_char,
        _cookie: *mut u64,
        _notify: Option<
            unsafe extern "C-unwind" fn(*mut c_void, u64, u64, u64, *mut c_void, usize),
        >,
        error: Option<unsafe extern "C-unwind" fn(*mut c_void, u64, i32)>,
        _timeout: u32,
        arg: *mut c_void,
    ) -> i32 {
        let token = arg as usize;
        let published = registry()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&token)
            .and_then(Weak::upgrade)
            .is_some();
        if !published {
            return -libc::EIO;
        }
        if let Some(error) = error {
            unsafe { error(arg, 0, -libc::ENOTCONN) };
        }
        0
    }

    #[test]
    fn registration_publishes_state_and_records_synchronous_errors() {
        let fns = UpdateWatchFns {
            watch: registration_watch,
            ..test_fns()
        };
        let watch = test_watch(fns);
        let object = CString::new("rbd_header.image1").unwrap();
        register_remote_watch(&watch, &watch.fns, watch.io, &object, watch.token).unwrap();
        assert_eq!(watch.loss_status(), -libc::ENOTCONN);
        let token = watch.token;
        drop(watch);
        assert!(
            registry()
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get(&token)
                .is_none()
        );
    }

    unsafe extern "C-unwind" fn rejected_ack(
        _: *mut c_void,
        _: *const c_char,
        notify_id: u64,
        _: u64,
        _: *const c_char,
        _: i32,
    ) -> i32 {
        -(notify_id as i32)
    }

    #[test]
    fn ack_submission_errors_preserve_healthy_watch_and_local_subscriptions() {
        let watch = test_watch(UpdateWatchFns {
            ack: rejected_ack,
            ..test_fns()
        });
        let handle = watch.register(noop_callback, ptr::null_mut()).unwrap();
        for error in [libc::ETIMEDOUT, libc::ENOENT] {
            watch.send_ack(error as u64, 23, Some(0));
            assert_eq!(watch.loss_status(), 0);
            assert!(watch.check() > 0);
            assert_eq!(watch.count(), 1);
        }
        watch.mark_loss(-libc::ENOTCONN, "watch_error");
        assert_eq!(watch.check(), -libc::ENOTCONN);
        assert_eq!(watch.unregister(handle), 0);
    }

    #[test]
    fn watch_error_is_not_ignored() {
        let watch = test_watch(UpdateWatchFns {
            check: failing_check,
            ..test_fns()
        });
        assert_eq!(watch.check(), -libc::ENOTCONN);
        assert_eq!(watch.loss_status(), -libc::ENOTCONN);
        let handle = watch.register(noop_callback, ptr::null_mut()).unwrap();
        assert_eq!(watch.unregister(handle), 0);
    }

    unsafe extern "C-unwind" fn reject_watch(
        _: *mut c_void,
        _: *const c_char,
        _: *mut u64,
        _: Option<unsafe extern "C-unwind" fn(*mut c_void, u64, u64, u64, *mut c_void, usize)>,
        _: Option<unsafe extern "C-unwind" fn(*mut c_void, u64, i32)>,
        _: u32,
        _: *mut c_void,
    ) -> i32 {
        -libc::ENOENT
    }

    #[test]
    fn local_tokens_survive_provider_loss_close_and_failed_replacement() {
        let first = test_watch(test_fns());
        let updates = Arc::clone(&first.updates);
        let old = updates.register(noop_callback, ptr::null_mut()).unwrap();
        first.mark_loss(-libc::ENOTCONN, "test");
        assert_eq!(first.check(), -libc::ENOTCONN);
        let new = updates.register(noop_callback, ptr::null_mut()).unwrap();
        assert_eq!(first.close(), 0);
        let mut replacement = test_watch(UpdateWatchFns {
            watch: reject_watch,
            ..test_fns()
        });
        Arc::get_mut(&mut replacement).unwrap().updates = Arc::clone(&updates);
        assert!(
            matches!(register_remote_watch(&replacement,&replacement.fns,replacement.io,&replacement.object,replacement.token),
            Err(ContextError::Remote(status)) if status == -libc::ENOENT)
        );
        assert_eq!(updates.count(), 2);
        assert_eq!(updates.unregister(old), 0);
        assert_eq!(updates.unregister(new), 0);
        let after = updates.register(noop_callback, ptr::null_mut()).unwrap();
        assert_eq!(updates.unregister(after), 0);
        assert_eq!(updates.close(), 0);
    }

    static TEARDOWN_ORDER: Mutex<Vec<u8>> = Mutex::new(Vec::new());
    static DESTROY_COUNT: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "C-unwind" fn ordered_unwatch(_io: *mut c_void, _cookie: u64) -> i32 {
        TEARDOWN_ORDER
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(1);
        0
    }

    unsafe extern "C-unwind" fn ordered_flush(_cluster: *mut c_void) -> i32 {
        TEARDOWN_ORDER
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(2);
        0
    }

    unsafe extern "C" fn ordered_destroy(_io: *mut c_void) {
        TEARDOWN_ORDER
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(3);
        DESTROY_COUNT.fetch_add(1, Ordering::SeqCst);
    }

    #[test]
    fn close_flushes_before_destroying_the_ioctx() {
        TEARDOWN_ORDER.lock().unwrap().clear();
        DESTROY_COUNT.store(0, Ordering::SeqCst);
        let watch = Arc::new(UpdateWatch {
            object: CString::new("rbd_header.image1").unwrap(),
            io: ptr::dangling_mut::<c_void>(),
            cluster: 2usize as *mut c_void,
            cookie: AtomicU64::new(23),
            fns: UpdateWatchFns {
                watch: noop_watch,
                unwatch: ordered_unwatch,
                flush: ordered_flush,
                check: healthy_check,
                ack: noop_ack,
            },
            destroy: ordered_destroy,
            token: TEST_TOKEN.fetch_add(1, Ordering::Relaxed),
            updates: ImageUpdates::new(0).unwrap(),
            lifecycle: Mutex::new(LifecycleState::default()),
            lifecycle_done: Condvar::new(),
        });
        assert_eq!(watch.close(), 0);
        assert_eq!(*TEARDOWN_ORDER.lock().unwrap(), vec![1, 2, 3]);
        assert_eq!(DESTROY_COUNT.load(Ordering::SeqCst), 1);
    }

    struct FailedFlushProbe {
        entered: std::sync::mpsc::Sender<()>,
        flushed: std::sync::mpsc::Sender<()>,
        release: Mutex<std::sync::mpsc::Receiver<()>>,
        finished: AtomicBool,
        acked: AtomicBool,
        flushed_after_ack: AtomicBool,
    }

    unsafe extern "C" fn blocked_update(arg: *mut c_void) {
        let probe = unsafe { &*arg.cast::<FailedFlushProbe>() };
        probe.entered.send(()).ok();
        if probe
            .release
            .lock()
            .unwrap()
            .recv_timeout(std::time::Duration::from_secs(5))
            .is_err()
        {
            rustyrados::diag!(
                "WARNING TIMEOUT blocked update callback exceeded 5s (failed-flush drain test)"
            );
        }
        probe.finished.store(true, Ordering::Release);
    }

    unsafe extern "C-unwind" fn flush_error_while_callback_runs(cluster: *mut c_void) -> i32 {
        let probe = unsafe { &*cluster.cast::<FailedFlushProbe>() };
        probe
            .flushed_after_ack
            .store(probe.acked.load(Ordering::Acquire), Ordering::Release);
        probe.flushed.send(()).ok();
        -libc::EIO
    }

    unsafe extern "C-unwind" fn record_blocked_ack(
        io: *mut c_void,
        _: *const c_char,
        _: u64,
        _: u64,
        _: *const c_char,
        _: i32,
    ) -> i32 {
        let probe = unsafe { &*io.cast::<FailedFlushProbe>() };
        probe
            .acked
            .store(probe.finished.load(Ordering::Acquire), Ordering::Release);
        0
    }

    #[test]
    fn shutdown_drains_callback_and_ack_before_failed_provider_flush() {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (flushed_tx, flushed_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let probe = Arc::new(FailedFlushProbe {
            entered: entered_tx,
            flushed: flushed_tx,
            release: Mutex::new(release_rx),
            finished: AtomicBool::new(false),
            acked: AtomicBool::new(false),
            flushed_after_ack: AtomicBool::new(false),
        });
        let mut watch = test_watch(UpdateWatchFns {
            flush: flush_error_while_callback_runs,
            ack: record_blocked_ack,
            ..test_fns()
        });
        Arc::get_mut(&mut watch).unwrap().cluster = Arc::as_ptr(&probe).cast_mut().cast();
        Arc::get_mut(&mut watch).unwrap().io = Arc::as_ptr(&probe).cast_mut().cast();
        watch
            .register(blocked_update, Arc::as_ptr(&probe).cast_mut().cast())
            .unwrap();
        let _drain = DrainOnDrop(&watch);
        watch.queue_update(Some((11, 23))).unwrap();
        recv(
            &entered_rx,
            "update callback entry",
            std::time::Duration::from_secs(5),
            "failed-flush drain test",
        );
        let close = {
            let watch = Arc::clone(&watch);
            let probe = Arc::clone(&probe);
            std::thread::spawn(move || {
                let status = watch.close();
                (status, probe.finished.load(Ordering::Acquire))
            })
        };
        release_tx.send(()).ok();
        receive(
            &flushed_rx,
            5,
            "provider flush after update strand shutdown",
        );
        let (status, finished) = close.join().unwrap();
        assert_eq!(status, -libc::EIO);
        assert!(probe.flushed_after_ack.load(Ordering::Acquire));
        assert!(
            finished,
            "close returned while callback still owned caller storage"
        );
    }

    static FAILURE_DESTROY_COUNT: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "C" fn failure_destroy(_io: *mut c_void) {
        FAILURE_DESTROY_COUNT.fetch_add(1, Ordering::SeqCst);
    }

    unsafe extern "C-unwind" fn failing_flush(_cluster: *mut c_void) -> i32 {
        -libc::EIO
    }

    #[test]
    fn failed_flush_retains_the_ioctx() {
        FAILURE_DESTROY_COUNT.store(0, Ordering::SeqCst);
        let io = Box::into_raw(Box::new(0u8)).cast::<c_void>();
        let watch = Arc::new(UpdateWatch {
            object: CString::new("rbd_header.image1").unwrap(),
            io,
            cluster: 2usize as *mut c_void,
            cookie: AtomicU64::new(23),
            fns: UpdateWatchFns {
                watch: noop_watch,
                unwatch: noop_unwatch,
                flush: failing_flush,
                check: healthy_check,
                ack: noop_ack,
            },
            destroy: failure_destroy,
            token: TEST_TOKEN.fetch_add(1, Ordering::Relaxed),
            updates: ImageUpdates::new(0).unwrap(),
            lifecycle: Mutex::new(LifecycleState::default()),
            lifecycle_done: Condvar::new(),
        });
        assert_eq!(watch.close(), -libc::EIO);
        assert_eq!(FAILURE_DESTROY_COUNT.load(Ordering::SeqCst), 0);
        assert!(
            retired_ioctxs()
                .lock()
                .unwrap()
                .contains(&(watch.io as usize))
        );
        let mut retired = retired_ioctxs().lock().unwrap();
        let index = retired
            .iter()
            .position(|&entry| entry == io as usize)
            .unwrap();
        retired.remove(index);
        unsafe { drop(Box::from_raw(io.cast::<u8>())) };
    }
    /// Child half of the watch foreign-boundary tests: the C++ provider shim
    /// delivers one notification, and either the ACK it submits throws
    /// (`watch-ack`, fatal) or the Rust callback panics (`watch-panic`,
    /// contained). The parent asserts the documented process outcome.
    #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
    #[test]
    fn watch_boundary_child() {
        let Ok(mode) = std::env::var(super::super::provider_shim::MODE_ENV) else {
            return;
        };
        use super::super::provider_shim;
        let shim = provider_shim::Shim::load(&mode);
        let fns = UpdateWatchFns {
            watch: shim.sym("rados_watch3"),
            unwatch: shim.sym("rados_unwatch2"),
            flush: shim.sym("rados_watch_flush"),
            check: shim.sym("rados_watch_check"),
            ack: shim.sym("rados_notify_ack"),
        };
        if mode == "watch-panic" {
            PANIC_IN_NOTIFY.store(true, Ordering::Release);
        }
        let watch = test_watch(fns);
        let status = register_remote_watch(&watch, &fns, watch.io, &watch.object, watch.token);
        assert_eq!(status.expect("the shim registration"), 23);
        if mode == "watch-panic" {
            assert_eq!(watch.loss_status(), -libc::EIO);
            assert_eq!(
                shim.flags() & provider_shim::FLAG_NOTIFY_RETURNED,
                provider_shim::FLAG_NOTIFY_RETURNED,
                "the contained callback must return to the provider"
            );
            // The dispatch marker must be released during unwinding, otherwise the
            // teardown on this thread refuses to close.
            assert_eq!(watch.close(), 0);
        }
    }

    #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
    #[test]
    fn provider_exception_inside_the_notification_callback_is_fatal() {
        use std::os::unix::process::ExitStatusExt;
        let output = super::super::provider_shim::run_child("watch_boundary_child", "watch-ack");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            None,
            "the ACK exception did not terminate the process: {stderr}"
        );
        assert_eq!(
            output.status.signal(),
            Some(libc::SIGABRT),
            "the ACK exception was not a controlled abort: {stderr}"
        );
        assert!(
            stderr.contains("SHIM ack-throws") && stderr.contains("fatal runtime error"),
            "the provider exception was not reported loudly: {stderr}"
        );
        assert!(
            !stderr.contains("SHIM notify-returned"),
            "the callback returned as if the ACK had succeeded: {stderr}"
        );
    }

    #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
    #[test]
    fn rust_panic_inside_the_notification_callback_is_contained() {
        let output = super::super::provider_shim::run_child("watch_boundary_child", "watch-panic");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "the contained callback panic ended the process: {stderr}"
        );
        assert!(
            stderr.contains("WARNING RBD provider callback panicked (source=notification"),
            "the contained panic was not reported: {stderr}"
        );
        assert!(
            stderr.contains("SHIM notify-returned"),
            "the provider did not observe the callback return: {stderr}"
        );
    }

    /// Probe of the provider calls a teardown makes, and on which thread.
    struct LastReferenceProbe {
        entered: std::sync::mpsc::Sender<()>,
        release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        closed: std::sync::mpsc::Sender<()>,
        close_thread: Mutex<Option<std::thread::ThreadId>>,
        unwatch: AtomicUsize,
        flush: AtomicUsize,
        destroy: AtomicUsize,
        panic_in_ack: bool,
    }
    unsafe extern "C-unwind" fn last_reference_ack(
        io: *mut c_void,
        _: *const c_char,
        _: u64,
        _: u64,
        _: *const c_char,
        _: i32,
    ) -> i32 {
        let probe = unsafe { &*io.cast::<LastReferenceProbe>() };
        probe.entered.send(()).ok();
        if let Some(release) = probe.release.lock().unwrap().take() {
            receive(&release, 5, "last-reference callback release");
        }
        if probe.panic_in_ack {
            panic!("provider ACK panic inside the notification callback");
        }
        0
    }
    unsafe extern "C-unwind" fn last_reference_unwatch(io: *mut c_void, _: u64) -> i32 {
        let probe = unsafe { &*io.cast::<LastReferenceProbe>() };
        probe.unwatch.fetch_add(1, Ordering::SeqCst);
        *probe.close_thread.lock().unwrap() = Some(std::thread::current().id());
        0
    }
    unsafe extern "C-unwind" fn last_reference_flush(io: *mut c_void) -> i32 {
        let probe = unsafe { &*io.cast::<LastReferenceProbe>() };
        probe.flush.fetch_add(1, Ordering::SeqCst);
        *probe.close_thread.lock().unwrap() = Some(std::thread::current().id());
        0
    }
    unsafe extern "C" fn last_reference_destroy(io: *mut c_void) {
        let probe = unsafe { &*io.cast::<LastReferenceProbe>() };
        probe.destroy.fetch_add(1, Ordering::SeqCst);
        *probe.close_thread.lock().unwrap() = Some(std::thread::current().id());
        probe.closed.send(()).ok();
    }

    /// The image drops its last handle while the notification callback owns the
    /// only other reference. The callback frame must retire that reference
    /// under the dispatch marker, so the final retirement hands the provider
    /// close to its own strand instead of running unwatch/flush on the provider
    /// callback thread. A second Arc outliving the marker (the previous bug)
    /// closes on the callback thread and fails the thread assertion.
    fn callback_last_reference_closes_off_the_callback_thread(panic_in_ack: bool) {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (closed_tx, closed_rx) = std::sync::mpsc::channel();
        let probe = Arc::new(LastReferenceProbe {
            entered: entered_tx,
            release: Mutex::new(Some(release_rx)),
            closed: closed_tx,
            close_thread: Mutex::new(None),
            unwatch: AtomicUsize::new(0),
            flush: AtomicUsize::new(0),
            destroy: AtomicUsize::new(0),
            panic_in_ack,
        });
        let mut watch = test_watch(UpdateWatchFns {
            unwatch: last_reference_unwatch,
            flush: last_reference_flush,
            ack: last_reference_ack,
            ..test_fns()
        });
        {
            let owned = Arc::get_mut(&mut watch).unwrap();
            owned.io = Arc::as_ptr(&probe).cast_mut().cast();
            owned.cluster = Arc::as_ptr(&probe).cast_mut().cast();
            owned.destroy = last_reference_destroy;
        }
        // A live registration keeps only a weak reference; the owner holds the
        // last strong one, exactly like an open image.
        registry()
            .lock()
            .unwrap()
            .insert(watch.token, Arc::downgrade(&watch));
        let token = watch.token;
        let callback = std::thread::spawn(move || {
            let mut payload = rustyrbd::encode_lock_acquired(rustyrbd::LockClientId::default());
            unsafe {
                notified(
                    token as *mut c_void,
                    7,
                    23,
                    0,
                    payload.as_mut_ptr().cast(),
                    payload.len(),
                )
            }
        });
        let callback_thread = callback.thread().id();
        receive(&entered_rx, 5, "notification callback ACK entry");
        // The callback now owns the only strong reference.
        drop(watch);
        release_tx.send(()).ok();
        receive(&closed_rx, 5, "cleanup strand provider close");
        callback.join().unwrap();
        assert_eq!(probe.unwatch.load(Ordering::SeqCst), 1, "unwatch calls");
        assert_eq!(probe.flush.load(Ordering::SeqCst), 1, "flush calls");
        assert_eq!(probe.destroy.load(Ordering::SeqCst), 1, "destroy calls");
        assert_ne!(
            *probe.close_thread.lock().unwrap(),
            Some(callback_thread),
            "the provider close ran on the provider callback thread"
        );
        assert!(
            registry().lock().unwrap().get(&token).is_none(),
            "the retired registration is still published"
        );
    }

    #[test]
    fn callback_last_reference_is_retired_under_the_dispatch_marker() {
        callback_last_reference_closes_off_the_callback_thread(false);
        callback_last_reference_closes_off_the_callback_thread(true);
    }
}
