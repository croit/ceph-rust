// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Owned writer watch recovery, independent of application operations.

use crate::{
    FlatImageWriter,
    image_api::{ImageActivity, WriteActivityPermit},
    rados_context::{CEPH_EBLOCKLISTED, HeadSource, RecoveryCancelled},
};
use rustyrados::diag;
use std::{
    sync::{Arc, Condvar, Mutex, Weak},
    time::{Duration, Instant},
};

#[cfg(feature = "lab-diagnostics")]
type LabHook = (unsafe extern "C" fn(*mut std::ffi::c_void), usize);
#[cfg(feature = "lab-diagnostics")]
static LAB_FAIL_NEXT_REWATCH_REGISTRATION: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "lab-diagnostics")]
static LAB_REWATCH_HOOK: Mutex<Option<LabHook>> = Mutex::new(None);
#[cfg(feature = "lab-diagnostics")]
static LAB_CLOSE_HOOK: Mutex<Option<LabHook>> = Mutex::new(None);

#[cfg(feature = "lab-diagnostics")]
pub(crate) fn arm_lab_recovery_close_hooks(rewatch: LabHook, close: LabHook) {
    *LAB_REWATCH_HOOK.lock().unwrap_or_else(|p| p.into_inner()) = Some(rewatch);
    *LAB_CLOSE_HOOK.lock().unwrap_or_else(|p| p.into_inner()) = Some(close);
}

#[cfg(feature = "lab-diagnostics")]
pub(crate) fn fail_next_lab_rewatch_registration() {
    LAB_FAIL_NEXT_REWATCH_REGISTRATION.store(true, std::sync::atomic::Ordering::Release);
}

pub(crate) fn consume_lab_rewatch_registration_failure() -> bool {
    #[cfg(feature = "lab-diagnostics")]
    return LAB_FAIL_NEXT_REWATCH_REGISTRATION.swap(false, std::sync::atomic::Ordering::AcqRel);
    #[cfg(not(feature = "lab-diagnostics"))]
    false
}

#[cfg(feature = "lab-diagnostics")]
fn fire_lab_hook(slot: &Mutex<Option<LabHook>>) {
    let hook = slot.lock().unwrap_or_else(|p| p.into_inner()).take();
    if let Some((callback, data)) = hook {
        unsafe { callback(data as *mut std::ffi::c_void) };
    }
}

#[cfg(feature = "lab-diagnostics")]
pub(crate) fn lab_rewatch_registered() {
    fire_lab_hook(&LAB_REWATCH_HOOK);
}

#[cfg(feature = "lab-diagnostics")]
pub(crate) fn lab_close_started() {
    fire_lab_hook(&LAB_CLOSE_HOOK);
}

/// Borrowed write admission shared by public and temporary image contexts.
#[derive(Clone, Copy)]
pub(crate) struct WriterAccess<'a> {
    activity: &'a Arc<ImageActivity>,
    writer: &'a Mutex<FlatImageWriter>,
}
impl<'a> WriterAccess<'a> {
    pub(crate) fn new(
        activity: &'a Arc<ImageActivity>,
        writer: &'a Mutex<FlatImageWriter>,
    ) -> Self {
        Self { activity, writer }
    }
    /// Wait before taking the owner mutex. Each batch releases its ticket
    /// before application progress, allowing recovery to drain that prefix.
    pub(crate) fn with<T>(
        self,
        operation: impl FnOnce(&mut FlatImageWriter) -> Result<T, i32>,
    ) -> Result<T, i32> {
        let turn = self.activity.reserve_write()?;
        turn.wait_turn();
        let mut writer = self.writer.lock().unwrap_or_else(|p| p.into_inner());
        operation(&mut writer)
    }
    pub(crate) fn copy_period(self) -> u64 {
        self.writer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .copy_period()
    }
}

/// An internal writable image has the same recovery lifetime as a C handle.
/// Close joins recovery before consuming the private owner and provider state.
pub(crate) struct TemporaryWriter {
    activity: Arc<ImageActivity>,
    writer: Option<Arc<Mutex<FlatImageWriter>>>,
}
impl TemporaryWriter {
    pub(crate) fn new(writer: FlatImageWriter) -> Self {
        let activity = Arc::new(ImageActivity::default());
        let writer = Arc::new(Mutex::new(writer));
        activity.bind_writer_recovery(&writer);
        Self {
            activity,
            writer: Some(writer),
        }
    }
    pub(crate) fn access(&self) -> WriterAccess<'_> {
        WriterAccess::new(
            &self.activity,
            self.writer.as_ref().expect("live temporary image"),
        )
    }
    /// Internal metadata stages own their short writer locks themselves.
    /// Keep the activity ticket through commit/publication, while allowing
    /// progress callbacks to yield it so writer recovery can drain.
    pub(crate) fn metadata_operation(
        &self,
        operation: impl FnOnce(
            &Mutex<FlatImageWriter>,
            &mut MetadataOperationPermit<'_>,
        ) -> Result<crate::flat_writer::CommittedUpdate, i32>,
        publish: impl FnOnce() -> i32,
    ) -> i32 {
        let mut permit = match MetadataOperationPermit::new(&self.activity) {
            Ok(permit) => permit,
            Err(status) => return status,
        };
        let writer = self.writer.as_ref().expect("live temporary image");
        operation(writer, &mut permit).map_or_else(|status| status, |update| update.finish(publish))
    }

    pub(crate) fn image_id(&self) -> Vec<u8> {
        self.writer
            .as_ref()
            .expect("live temporary image")
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .image_id()
            .to_vec()
    }

    /// The head source of the wrapped image: `Legacy` for a format-1 copy
    /// destination, `V2` otherwise.
    pub(crate) fn head_source(&self) -> Option<HeadSource> {
        self.writer
            .as_ref()
            .expect("live temporary image")
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .head_source()
    }
    fn finish(&mut self) -> i32 {
        let Some(writer) = self.writer.take() else {
            return 0;
        };
        self.activity.close_and_wait_operations();
        match Arc::try_unwrap(writer) {
            Ok(writer) => writer
                .into_inner()
                .unwrap_or_else(|p| p.into_inner())
                .close(),
            Err(_) => -libc::EBUSY,
        }
    }
    pub(crate) fn close(mut self) -> i32 {
        self.finish()
    }
}

/// Serial metadata-operation admission that can yield around user progress.
pub(crate) struct MetadataOperationPermit<'a> {
    activity: &'a Arc<ImageActivity>,
    // The serial ticket is yielded around progress so recovery can drain it.
    // Keep the operation itself pinned until the callback and resumed work
    // have finished, so image close cannot mistake the yielded interval for
    // a completed operation.
    _operation: super::image_api::ReadPermit,
    turn: Option<WriteActivityPermit>,
}

impl<'a> MetadataOperationPermit<'a> {
    fn new(activity: &'a Arc<ImageActivity>) -> Result<Self, i32> {
        let operation = activity.reserve()?;
        let turn = activity.reserve_write()?;
        turn.wait_turn();
        Ok(Self {
            activity,
            _operation: operation,
            turn: Some(turn),
        })
    }

    /// Let watch recovery drain while a progress callback runs, then rejoin
    /// the serial write order before the metadata operation continues.
    pub(crate) fn progress(&mut self, callback: impl FnOnce() -> i32) -> i32 {
        drop(self.turn.take());
        let result = callback();
        let turn = match self.activity.reserve_write() {
            Ok(turn) => turn,
            Err(status) => return status,
        };
        turn.wait_turn();
        self.turn = Some(turn);
        result
    }
}
impl Drop for TemporaryWriter {
    fn drop(&mut self) {
        let status = self.finish();
        if status != 0 {
            diag!("WARNING RBD temporary writer close failed ({status})");
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AcquireStep {
    Complete(i32),
    Contended,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RequestStep {
    Recheck,
    Refused(i32),
    Resend(Duration),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OwnerWork {
    Rewatch,
    Release,
    Acquire,
}

pub(crate) trait RecoveryDriver: Send + Sync {
    fn acquire(&self, closing: &dyn Fn() -> bool) -> Result<AcquireStep, RecoveryCancelled>;
    fn request_owner(&self) -> Result<RequestStep, i32>;
    fn release_failed(&self, status: i32);
    fn begin_explicit_release(&self) -> Result<(), i32>;
    fn rewatch(&self, closing: &dyn Fn() -> bool) -> Result<i32, RecoveryCancelled>;
    fn publish_update(&self);
    fn recover_cookie(&self) -> Result<(bool, i32), RecoveryCancelled>;
    fn cooperative_release(&self, closing: &dyn Fn() -> bool) -> Result<i32, RecoveryCancelled>;
    fn begin_close(&self);
    fn is_release_owner(&self) -> bool;
    fn has_prepared_owner(&self) -> bool;
    fn fallback(
        &self,
        reacquire: bool,
        closing: &dyn Fn() -> bool,
    ) -> Result<i32, RecoveryCancelled>;
}

struct WriterDriver {
    writer: Weak<Mutex<FlatImageWriter>>,
    managed: Arc<crate::rados_context::ManagedOwner>,
}
impl RecoveryDriver for WriterDriver {
    fn acquire(&self, closing: &dyn Fn() -> bool) -> Result<AcquireStep, RecoveryCancelled> {
        let writer = self.writer.upgrade().ok_or(RecoveryCancelled)?;
        if closing() {
            return Err(RecoveryCancelled);
        }
        let result = writer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .try_acquire_managed_owner();
        Ok(match result {
            Ok(()) => AcquireStep::Complete(0),
            Err(error) if error.waits_for_peer() => AcquireStep::Contended,
            Err(error) => AcquireStep::Complete(error.status()),
        })
    }
    fn request_owner(&self) -> Result<RequestStep, i32> {
        let writer = self.writer.upgrade().ok_or(-libc::ESHUTDOWN)?;
        let request = writer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .peer_request_transport()?;
        // The request owns an independent provider context. The writer mutex
        // is released before waiting for peer callbacks and their ACKs.
        let status = request.send();
        Ok(match status {
            status if status == -libc::EROFS => RequestStep::Refused(status),
            status if status == -libc::ETIMEDOUT => RequestStep::Recheck,
            status if status >= 0 => RequestStep::Resend(request.resend_delay()?),
            _ => RequestStep::Resend(Duration::from_secs(1)),
        })
    }
    fn release_failed(&self, status: i32) {
        self.managed.release_failed(status);
    }
    fn begin_explicit_release(&self) -> Result<(), i32> {
        self.managed.begin_explicit_release()
    }

    fn rewatch(&self, closing: &dyn Fn() -> bool) -> Result<i32, RecoveryCancelled> {
        let Some(writer) = self.writer.upgrade() else {
            return Err(RecoveryCancelled);
        };
        writer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .recover_watch(closing)
    }
    fn publish_update(&self) {
        if let Some(writer) = self.writer.upgrade() {
            writer
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .publish_recovery_update();
        }
    }
    fn recover_cookie(&self) -> Result<(bool, i32), RecoveryCancelled> {
        let Some(writer) = self.writer.upgrade() else {
            return Err(RecoveryCancelled);
        };
        let mut writer = writer.lock().unwrap_or_else(|p| p.into_inner());
        let owned = writer.recovery_has_owner();
        Ok((owned, writer.recover_owner_cookie()))
    }
    fn cooperative_release(&self, closing: &dyn Fn() -> bool) -> Result<i32, RecoveryCancelled> {
        let Some(writer) = self.writer.upgrade() else {
            return Err(RecoveryCancelled);
        };
        if closing() {
            return Err(RecoveryCancelled);
        }
        let status = writer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .recover_owner_drained(false, closing)?;
        if status != 0 {
            self.managed.release_failed(status);
        }
        Ok(status)
    }
    fn begin_close(&self) {
        self.managed.close();
    }
    fn is_release_owner(&self) -> bool {
        self.managed.is_release_owner()
    }
    fn has_prepared_owner(&self) -> bool {
        // Failed release is retained cleanup intent, not permission to regain
        // DATA ownership merely because the transport reconnects.
        if self.managed.retained_failure().is_some() {
            return false;
        }
        self.writer.upgrade().is_some_and(|writer| {
            writer
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .recovery_has_prepared_owner()
        })
    }
    fn fallback(
        &self,
        reacquire: bool,
        closing: &dyn Fn() -> bool,
    ) -> Result<i32, RecoveryCancelled> {
        let Some(writer) = self.writer.upgrade() else {
            return Err(RecoveryCancelled);
        };
        writer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .recover_owner_drained(reacquire, closing)
    }
}

/// One accepted owner-work cohort retains its result across later work/close.
#[derive(Debug, Default)]
pub(crate) struct OwnerCompletion {
    result: Mutex<Option<i32>>,
    done: Condvar,
}
impl OwnerCompletion {
    fn complete(&self, status: i32) {
        let mut result = self.result.lock().unwrap_or_else(|p| p.into_inner());
        if result.is_none() {
            *result = Some(status);
            self.done.notify_all();
        }
    }
    pub(crate) fn wait(&self) -> i32 {
        let mut result = self.result.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            if let Some(status) = *result {
                return status;
            }
            result = self.done.wait(result).unwrap_or_else(|p| p.into_inner());
        }
    }
}

#[derive(Debug, Default)]
struct State {
    running: bool,
    closing: bool,
    again: bool,
    terminal: bool,
    terminal_status: i32,
    #[cfg(feature = "experimental-aio")]
    cancelled: bool,
    fallback_required: bool,
    fallback_restore: bool,
    release_requested: bool,
    release_completion: Option<Arc<OwnerCompletion>>,
    acquire_completion: Option<Arc<OwnerCompletion>>,
    hint_generation: u64,
}

pub(crate) struct WriterRecovery {
    activity: Weak<ImageActivity>,
    driver: Arc<dyn RecoveryDriver>,
    state: Mutex<State>,
    done: Condvar,
}
impl std::fmt::Debug for WriterRecovery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriterRecovery")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}
impl WriterRecovery {
    pub(crate) fn new(
        activity: &Arc<ImageActivity>,
        writer: &Arc<Mutex<FlatImageWriter>>,
    ) -> Arc<Self> {
        let managed = writer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .managed_owner();
        Self::with_managed_driver(
            activity,
            Arc::new(WriterDriver {
                writer: Arc::downgrade(writer),
                managed: Arc::clone(&managed),
            }),
            managed,
        )
    }

    /// Bind one concrete image driver to the shared acquire/recovery engine.
    /// DATA and lifecycle owners use the same publication and release hooks.
    pub(crate) fn with_managed_driver(
        activity: &Arc<ImageActivity>,
        driver: Arc<dyn RecoveryDriver>,
        managed: Arc<crate::rados_context::ManagedOwner>,
    ) -> Arc<Self> {
        activity.install_managed_owner(Arc::clone(&managed));
        let recovery = Self::with_driver(activity, driver);
        let weak = Arc::downgrade(&recovery);
        managed.bind_release(Arc::new(move || {
            weak.upgrade().ok_or(-libc::ESHUTDOWN)?.request_release()
        }));
        let weak = Arc::downgrade(&recovery);
        managed.bind_wake(Arc::new(move || {
            if let Some(recovery) = weak.upgrade() {
                recovery.wake();
            }
        }));
        recovery
    }
    fn with_driver(activity: &Arc<ImageActivity>, driver: Arc<dyn RecoveryDriver>) -> Arc<Self> {
        let recovery = Arc::new(Self {
            activity: Arc::downgrade(activity),
            driver,
            state: Mutex::new(State::default()),
            done: Condvar::new(),
        });
        activity.install_writer_recovery(Arc::clone(&recovery));
        recovery
    }
    pub(crate) fn request(self: &Arc<Self>) {
        if let Err(status) = self.start(OwnerWork::Rewatch) {
            diag!("WARNING RBD watch recovery request rejected ({status})");
        }
    }
    fn request_release(self: &Arc<Self>) -> Result<(), i32> {
        self.start(OwnerWork::Release)
    }
    fn pending_release(&self) -> Option<Arc<OwnerCompletion>> {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if self.driver.is_release_owner() {
            state.release_completion.clone()
        } else {
            None
        }
    }
    pub(crate) fn acquire(self: &Arc<Self>) -> i32 {
        match self.acquire_cohort() {
            Ok(completion) => completion.wait(),
            Err(status) => status,
        }
    }
    pub(crate) fn acquire_cohort(self: &Arc<Self>) -> Result<Arc<OwnerCompletion>, i32> {
        let completion = {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if state.closing {
                return Err(-libc::ESHUTDOWN);
            }
            if state.terminal {
                return Err(state.terminal_status);
            }
            if let Some(completion) = &state.acquire_completion {
                return Ok(Arc::clone(completion));
            }
            let completion = Arc::new(OwnerCompletion::default());
            state.acquire_completion = Some(Arc::clone(&completion));
            completion
        };
        if let Err(status) = self.start(OwnerWork::Acquire) {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if state
                .acquire_completion
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &completion))
            {
                state.acquire_completion.take();
            }
            completion.complete(status);
        }
        Ok(completion)
    }
    pub(crate) fn release_explicit(self: &Arc<Self>) -> i32 {
        if let Some(completion) = self.pending_release() {
            return completion.wait();
        }
        let (completion, created) = {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if state.closing {
                return -libc::ESHUTDOWN;
            }
            if state.terminal {
                return state.terminal_status;
            }
            if let Err(status) = self.driver.begin_explicit_release() {
                return status;
            }
            if let Some(completion) = &state.release_completion {
                (Arc::clone(completion), false)
            } else {
                let completion = Arc::new(OwnerCompletion::default());
                state.release_completion = Some(Arc::clone(&completion));
                (completion, true)
            }
        };
        if created && let Err(status) = self.start(OwnerWork::Release) {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if state
                .release_completion
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &completion))
            {
                state.release_completion.take();
            }
            completion.complete(status);
        }
        completion.wait()
    }
    fn signal_locked(&self, state: &mut State) {
        match state.hint_generation.checked_add(1) {
            Some(generation) => state.hint_generation = generation,
            None => {
                state.terminal = true;
                state.terminal_status = -libc::EOVERFLOW;
            }
        }
        self.done.notify_all();
    }
    pub(crate) fn wake(&self) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        self.signal_locked(&mut state);
    }
    fn start(self: &Arc<Self>, work: OwnerWork) -> Result<(), i32> {
        let activity = self.activity.upgrade().ok_or(-libc::ESHUTDOWN)?;
        let fence = {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if state.closing {
                return Err(-libc::ESHUTDOWN);
            }
            if state.terminal {
                return Err(state.terminal_status);
            }
            // The first caller can be overtaken by already-running owner work
            // that completes its cohort before this start call obtains state.
            if work == OwnerWork::Acquire && state.acquire_completion.is_none() {
                return Ok(());
            }
            if work == OwnerWork::Release {
                state.fallback_restore = false;
            }
            if work == OwnerWork::Release && state.release_completion.is_none() {
                state.release_completion = Some(Arc::new(OwnerCompletion::default()));
            }
            if state.running {
                state.again |= work == OwnerWork::Rewatch;
                state.release_requested |= work == OwnerWork::Release;
                self.signal_locked(&mut state);
                return Ok(());
            }
            let fence = match activity.begin_writer_recovery() {
                Ok(fence) => fence,
                Err(status) => {
                    if let Some(completion) = state.release_completion.take() {
                        completion.complete(status);
                    }
                    if let Some(completion) = state.acquire_completion.take() {
                        completion.complete(status);
                    }
                    return Err(status);
                }
            };
            state.running = true;
            state.again |= work == OwnerWork::Rewatch;
            state.release_requested |= work == OwnerWork::Release;
            #[cfg(feature = "experimental-aio")]
            {
                state.cancelled = false;
            }
            fence
        };
        let recovery = Arc::clone(self);
        let worker_activity = Arc::clone(&activity);
        // Construct Flight inside the started thread, so a failed spawn can
        // report its actual error consistently to all coalesced waiters.
        let started = std::thread::Builder::new()
            .name("rustyrbd-owner-work".into())
            .spawn(move || {
                RecoveryFlight {
                    recovery,
                    activity: worker_activity,
                    fence,
                    finished: false,
                }
                .run();
            });
        if let Err(error) = started {
            let status = -error.raw_os_error().unwrap_or(libc::EIO);
            diag!("WARNING RBD owner work could not start ({error})");
            self.launch_failed(&activity, status);
            return Err(status);
        }
        Ok(())
    }
    fn launch_failed(&self, activity: &ImageActivity, status: i32) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let release = state.release_requested || state.release_completion.is_some();
        let fence_error = if state.again || release { status } else { 0 };
        state.running = false;
        if let Some(completion) = state.release_completion.take() {
            completion.complete(status);
        }
        if let Some(completion) = state.acquire_completion.take() {
            completion.complete(status);
        }
        activity.finish_writer_recovery(fence_error);
        self.done.notify_all();
        drop(state);
        if release {
            self.driver.release_failed(status);
        }
    }
    fn acquire_control(&self, activity: &ImageActivity) -> Result<Option<u64>, AcquireRun> {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.closing || activity.recovery_closing() {
            return Err(AcquireRun::Cancelled);
        }
        if activity.snapshot_selected_for_operations() {
            return Err(AcquireRun::Complete(-libc::EINVAL));
        }
        if state.terminal {
            return Err(AcquireRun::Complete(state.terminal_status));
        }
        if state.again || state.release_requested {
            return Ok(None);
        }
        Ok(Some(state.hint_generation))
    }
    fn wait_peer(
        &self,
        activity: &ImageActivity,
        generation: u64,
        delay: Duration,
    ) -> Result<PeerWake, AcquireRun> {
        let Some(deadline) = Instant::now().checked_add(delay) else {
            return Err(AcquireRun::Complete(-libc::EOVERFLOW));
        };
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            if state.closing || activity.recovery_closing() {
                return Err(AcquireRun::Cancelled);
            }
            if activity.snapshot_selected_for_operations() {
                return Err(AcquireRun::Complete(-libc::EINVAL));
            }
            if state.terminal {
                return Err(AcquireRun::Complete(state.terminal_status));
            }
            if state.again || state.release_requested {
                return Err(AcquireRun::Interrupted);
            }
            if state.hint_generation != generation {
                return Ok(PeerWake::Hint);
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(PeerWake::Resend);
            }
            let (next, _) = self
                .done
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|p| p.into_inner());
            state = next;
        }
    }
    fn acquire_owner(&self, activity: &ImageActivity, fence: u64) -> AcquireRun {
        if activity.wait_recovery_write_fence(fence).is_err() {
            return AcquireRun::Cancelled;
        }
        'acquire: loop {
            // Capture before the attempt AND before notify so a concurrent
            // release/acquired hint cannot be lost between RPC and CV wait.
            let generation = match self.acquire_control(activity) {
                Ok(Some(generation)) => generation,
                Ok(None) => return AcquireRun::Interrupted,
                Err(result) => return result,
            };
            let closing = || self.closing(activity);
            let attempt = match self.driver.acquire(&closing) {
                Ok(attempt) => attempt,
                Err(RecoveryCancelled) => return AcquireRun::Cancelled,
            };
            let control = self.acquire_control(activity);
            if let Err(result) = control {
                return result;
            }
            if let AcquireStep::Complete(status) = attempt {
                return AcquireRun::Complete(status);
            }
            if matches!(control, Ok(None)) {
                return AcquireRun::Interrupted;
            }
            loop {
                match self.acquire_control(activity) {
                    Ok(Some(current)) if current != generation => continue 'acquire,
                    Ok(Some(_)) => {}
                    Ok(None) => return AcquireRun::Interrupted,
                    Err(result) => return result,
                }
                let reply = match self.driver.request_owner() {
                    Ok(reply) => reply,
                    Err(status) => return AcquireRun::Complete(status),
                };
                match self.acquire_control(activity) {
                    Ok(Some(_)) => {}
                    Ok(None) => return AcquireRun::Interrupted,
                    Err(result) => return result,
                }
                let delay = match reply {
                    RequestStep::Refused(status) => return AcquireRun::Complete(status),
                    RequestStep::Recheck => continue 'acquire,
                    RequestStep::Resend(delay) => delay,
                };
                match self.wait_peer(activity, generation, delay) {
                    Ok(PeerWake::Hint) => continue 'acquire,
                    Ok(PeerWake::Resend) => {
                        diag!(
                            "WARNING TIMEOUT RBD lock request resend exceeded {}s (waiting for peer release)",
                            delay.as_secs_f64()
                        );
                        // Resend the protocol request, not DATA or class lock.
                    }
                    Err(result) => return result,
                }
            }
        }
    }
    fn release(&self, activity: &ImageActivity, fence: u64) -> Outcome {
        let closing = || self.closing(activity);
        let result = if activity.wait_recovery_write_fence(fence).is_err() || closing() {
            Err(RecoveryCancelled)
        } else {
            self.driver.cooperative_release(&closing)
        };
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        match result {
            Ok(status) => {
                if status == 0 {
                    state.fallback_required = false;
                    state.fallback_restore = false;
                }
                if let Some(completion) = state.release_completion.take() {
                    completion.complete(status);
                }
                Outcome::finished(status)
            }
            Err(RecoveryCancelled) => {
                // A provisional async-close can fail; keep accepted release
                // intent until its owner either resumes or commits close.
                state.release_requested = true;
                Outcome::cancelled()
            }
        }
    }
    fn closing(&self, activity: &ImageActivity) -> bool {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).closing || activity.recovery_closing()
    }
    fn attempt(&self, activity: &ImageActivity, fence: u64) -> Outcome {
        let closing = || self.closing(activity);
        loop {
            if closing() {
                return Outcome::cancelled();
            }
            self.state.lock().unwrap_or_else(|p| p.into_inner()).again = false;
            let Ok(status) = self.driver.rewatch(&closing) else {
                return Outcome::cancelled();
            };
            if closing() {
                return Outcome::cancelled();
            }
            if status != 0 && !Outcome::finished(status).terminal {
                diag!("WARNING RBD writer rewatch attempt failed ({status})");
                continue;
            }
            if status == 0 && self.state.lock().unwrap_or_else(|p| p.into_inner()).again {
                continue;
            }
            self.driver.publish_update();
            if closing() {
                return Outcome::cancelled();
            }
            let pending_fallback = self
                .state
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .fallback_required;
            if !pending_fallback {
                let (owned, cookie_status) = if status == 0 {
                    let Ok(result) = self.driver.recover_cookie() else {
                        return Outcome::cancelled();
                    };
                    result
                } else {
                    (true, status)
                };
                if cookie_status == 0 {
                    return Outcome::finished(0);
                }
                if !owned {
                    return Outcome::finished(cookie_status);
                }
                // Record the original recovery intent BEFORE cleanup can
                // remove its leases. Later attempts must not infer intent from
                // whatever handles survived a failed restoration.
                let restore = self.driver.has_prepared_owner();
                let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
                state.fallback_restore = restore && !state.release_requested;
                state.fallback_required = true;
            }
            // No client writeback cache exists: completed serial tickets are
            // the durable write prefix. Reads need no transferred write lease.
            // Scans retain tickets outside the writer mutex, so wait here.
            if activity.wait_recovery_write_fence(fence).is_err() {
                return Outcome::cancelled();
            }
            if closing() {
                return Outcome::cancelled();
            }
            let reacquire = {
                let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
                status == 0 && !state.release_requested && state.fallback_restore
            };
            let Ok(fallback) = self.driver.fallback(reacquire, &closing) else {
                return Outcome::cancelled();
            };
            if fallback == 0 {
                let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
                state.fallback_required = false;
                state.fallback_restore = false;
            }
            // A terminal registration failure is the admission result even
            // when retiring the old owner also fails. Cleanup cannot make a
            // blocklisted/deleted image recoverable or replace its public errno.
            if Outcome::finished(status).terminal {
                if fallback != 0 {
                    diag!(
                        "WARNING RBD terminal watch cleanup failed (watch={status}, cleanup={fallback})"
                    );
                }
                return Outcome::finished(status);
            }
            return Outcome::finished(if fallback != 0 { fallback } else { status });
        }
    }
    #[cfg(feature = "experimental-aio")]
    pub(crate) fn resume_cancelled_close(self: &Arc<Self>) {
        let resume = {
            let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            state.running || state.cancelled
        };
        if resume {
            self.request();
        }
    }
    pub(crate) fn close(&self) {
        self.driver.begin_close();
        if let Some(activity) = self.activity.upgrade() {
            activity.seal_operations();
        }
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.closing = true;
        self.done.notify_all();
        while state.running {
            state = self.done.wait(state).unwrap_or_else(|p| p.into_inner());
        }
        if let Some(completion) = state.release_completion.take() {
            completion.complete(-libc::ESHUTDOWN);
        }
        if let Some(completion) = state.acquire_completion.take() {
            completion.complete(-libc::ESHUTDOWN);
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum AcquireRun {
    Complete(i32),
    Interrupted,
    Cancelled,
}
enum PeerWake {
    Hint,
    Resend,
}

struct Outcome {
    status: i32,
    terminal: bool,
    cancelled: bool,
}
impl Outcome {
    fn finished(status: i32) -> Self {
        Self {
            status,
            terminal: status == -CEPH_EBLOCKLISTED
                || status == -libc::ENOENT
                || status == -libc::EOVERFLOW,
            cancelled: false,
        }
    }
    fn cancelled() -> Self {
        Self {
            status: -libc::ESHUTDOWN,
            terminal: false,
            cancelled: true,
        }
    }
}

struct RecoveryFlight {
    recovery: Arc<WriterRecovery>,
    activity: Arc<ImageActivity>,
    fence: u64,
    finished: bool,
}
impl RecoveryFlight {
    fn run(mut self) {
        loop {
            let rewatch = self
                .recovery
                .state
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .again;
            let mut outcome = if rewatch {
                self.recovery.attempt(&self.activity, self.fence)
            } else {
                Outcome::finished(0)
            };
            if !outcome.terminal && !outcome.cancelled {
                let release = {
                    let mut state = self
                        .recovery
                        .state
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    if !state.again && state.release_requested {
                        state.release_requested = false;
                        true
                    } else {
                        false
                    }
                };
                if release {
                    outcome = self.recovery.release(&self.activity, self.fence);
                }
            }
            if outcome.status == 0 && !outcome.cancelled {
                let acquire = {
                    let state = self
                        .recovery
                        .state
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    !state.again && !state.release_requested && state.acquire_completion.is_some()
                };
                if acquire {
                    match self.recovery.acquire_owner(&self.activity, self.fence) {
                        AcquireRun::Complete(status) => {
                            let mut state = self
                                .recovery
                                .state
                                .lock()
                                .unwrap_or_else(|p| p.into_inner());
                            if let Some(completion) = state.acquire_completion.take() {
                                completion.complete(status);
                            }
                            // Setup/image/limit errors settle only this cohort.
                            // Transport blocklisting is connection-wide. Local
                            // generation overflow is retained separately in State.
                            outcome = Outcome::finished(if status == -CEPH_EBLOCKLISTED {
                                status
                            } else {
                                0
                            });
                        }
                        AcquireRun::Interrupted => {}
                        AcquireRun::Cancelled => outcome = Outcome::cancelled(),
                    }
                }
            }
            let mut state = self
                .recovery
                .state
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if outcome.cancelled && rewatch {
                state.again = true;
            }
            if state.terminal {
                outcome = Outcome::finished(state.terminal_status);
            }
            if (!outcome.terminal
                && (state.again
                    || state.release_requested
                    || (outcome.status == 0 && state.acquire_completion.is_some()))
                || outcome.cancelled)
                && !state.closing
                && !self.activity.recovery_closing()
            {
                drop(state);
                continue;
            }
            state.terminal = outcome.terminal;
            state.terminal_status = if outcome.terminal { outcome.status } else { 0 };
            #[cfg(feature = "experimental-aio")]
            {
                state.cancelled = outcome.cancelled;
            }
            state.running = false;
            if (!outcome.cancelled || state.closing)
                && let Some(completion) = state.release_completion.take()
            {
                completion.complete(outcome.status);
            }
            if (!outcome.cancelled || state.closing)
                && let Some(completion) = state.acquire_completion.take()
            {
                completion.complete(outcome.status);
            }
            self.activity.finish_writer_recovery(outcome.status);
            self.recovery.done.notify_all();
            self.finished = true;
            return;
        }
    }
}
impl Drop for RecoveryFlight {
    fn drop(&mut self) {
        if !self.finished {
            let mut state = self
                .recovery
                .state
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            state.running = false;
            let failed_release = state.release_requested || state.release_completion.is_some();
            if let Some(completion) = state.release_completion.take() {
                completion.complete(-libc::EIO);
            }
            if let Some(completion) = state.acquire_completion.take() {
                completion.complete(-libc::EIO);
            }
            self.activity.finish_writer_recovery(-libc::EIO);
            self.recovery.done.notify_all();
            drop(state);
            if failed_release {
                self.recovery.driver.release_failed(-libc::EIO);
            }
            diag!("WARNING RBD writer recovery did not complete; writes remain fenced");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use deadline::testkit::timeout;
    use std::{
        collections::VecDeque,
        sync::{
            atomic::{AtomicBool, AtomicI32, Ordering},
            mpsc,
        },
    };

    const WAIT: std::time::Duration = std::time::Duration::from_secs(5);

    struct Driver {
        events: Mutex<Vec<&'static str>>,
        watch_results: Mutex<VecDeque<i32>>,
        acquire_results: Mutex<VecDeque<AcquireStep>>,
        request_results: Mutex<VecDeque<Result<RequestStep, i32>>>,
        hint_on_acquire: AtomicBool,
        hint_on_request: AtomicBool,
        cookie_error: AtomicI32,
        work_error: AtomicI32,
        fallback_error: AtomicI32,
        repeat_cookie: AtomicBool,
        preparation_only: AtomicBool,
        lose_prepared_on_fallback: AtomicBool,
        repeat_fallback: AtomicBool,
        recovery: Mutex<Weak<WriterRecovery>>,
        entered: Mutex<Option<mpsc::Sender<()>>>,
        release: Mutex<Option<mpsc::Receiver<()>>>,
    }
    impl Driver {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                events: Mutex::new(Vec::new()),
                watch_results: Mutex::new(VecDeque::new()),
                acquire_results: Mutex::new(VecDeque::new()),
                request_results: Mutex::new(VecDeque::new()),
                hint_on_acquire: AtomicBool::new(false),
                hint_on_request: AtomicBool::new(false),
                cookie_error: AtomicI32::new(0),
                work_error: AtomicI32::new(0),
                fallback_error: AtomicI32::new(0),
                repeat_cookie: AtomicBool::new(false),
                preparation_only: AtomicBool::new(false),
                lose_prepared_on_fallback: AtomicBool::new(false),
                repeat_fallback: AtomicBool::new(false),
                recovery: Mutex::new(Weak::new()),
                entered: Mutex::new(None),
                release: Mutex::new(None),
            })
        }
        fn bind(self: &Arc<Self>, activity: &Arc<ImageActivity>) -> Arc<WriterRecovery> {
            let recovery = WriterRecovery::with_driver(activity, self.clone());
            *self.recovery.lock().unwrap() = Arc::downgrade(&recovery);
            recovery
        }
        fn event(&self, name: &'static str) {
            self.events.lock().unwrap().push(name);
        }
    }

    #[test]
    fn metadata_progress_keeps_close_fence_until_callback_returns() {
        let activity = Arc::new(ImageActivity::default());
        let mut permit = MetadataOperationPermit::new(&activity).unwrap();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (close_started_tx, close_started_rx) = mpsc::channel();
        let close_finished = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let closing_activity = Arc::clone(&activity);
        let close_finished_flag = Arc::clone(&close_finished);
        let close = std::thread::spawn(move || {
            close_started_tx.send(()).unwrap();
            closing_activity.close_and_wait_operations();
            close_finished_flag.store(true, Ordering::Release);
        });
        let observed_activity = Arc::clone(&activity);
        let observed_fence = std::thread::spawn(move || {
            receive(&entered_rx, "metadata progress entry");
            receive(&close_started_rx, "metadata close start");
            let deadline = Instant::now() + Duration::from_secs(1);
            while !observed_activity.operations_closing() && Instant::now() < deadline {
                std::thread::yield_now();
            }
            assert!(
                observed_activity.operations_closing(),
                "close did not begin"
            );
            let close_waited = !close_finished.load(Ordering::Acquire);
            release_tx.send(()).unwrap();
            close_waited
        });

        assert_eq!(
            permit.progress(|| {
                entered_tx.send(()).unwrap();
                receive(&release_rx, "metadata progress release");
                0
            }),
            -libc::ESHUTDOWN
        );
        assert!(observed_fence.join().unwrap());
        drop(permit);
        close.join().unwrap();
    }

    #[test]
    fn progress_ticket_lets_watch_recovery_drain_without_releasing_serial_order() {
        let activity = Arc::new(ImageActivity::default());
        let permit = activity.reserve_write().unwrap();
        permit.wait_turn();
        let fence = activity.begin_writer_recovery().unwrap();
        let recovery_activity = Arc::clone(&activity);
        let (drained_tx, drained_rx) = mpsc::channel();
        let recovery = std::thread::spawn(move || {
            drained_tx
                .send(recovery_activity.wait_recovery_write_fence(fence))
                .unwrap();
        });

        assert_eq!(
            permit.progress(|| match drained_rx.recv_timeout(Duration::from_secs(1)) {
                Ok(Ok(())) => 0,
                Ok(Err(status)) => status,
                Err(mpsc::RecvTimeoutError::Timeout) => -libc::ETIMEDOUT,
                Err(mpsc::RecvTimeoutError::Disconnected) => -libc::EIO,
            }),
            0,
            "recovery must drain the prefix before the active progress ticket"
        );
        assert_eq!(activity.completed_write_for_test(), 0);
        activity.finish_writer_recovery(0);
        drop(permit);
        recovery.join().unwrap();
        assert_eq!(activity.completed_write_for_test(), 1);
    }

    impl RecoveryDriver for Driver {
        fn acquire(&self, closing: &dyn Fn() -> bool) -> Result<AcquireStep, RecoveryCancelled> {
            self.event("acquire");
            if let Some(entered) = self.entered.lock().unwrap().take() {
                entered.send(()).unwrap();
            }
            if let Some(release) = self.release.lock().unwrap().take() {
                receive(&release, "acquire provider release");
            }
            if closing() {
                return Err(RecoveryCancelled);
            }
            if self.hint_on_acquire.swap(false, Ordering::AcqRel) {
                self.recovery.lock().unwrap().upgrade().unwrap().wake();
            }
            Ok(self
                .acquire_results
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected header acquire"))
        }
        fn request_owner(&self) -> Result<RequestStep, i32> {
            self.event("request");
            if self.hint_on_request.swap(false, Ordering::AcqRel) {
                self.recovery.lock().unwrap().upgrade().unwrap().wake();
            }
            self.request_results
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected peer request")
        }
        fn release_failed(&self, status: i32) {
            self.work_error.store(status, Ordering::Release);
            self.event("release-failed");
        }
        fn begin_explicit_release(&self) -> Result<(), i32> {
            self.event("explicit-release");
            Ok(())
        }

        fn cooperative_release(
            &self,
            closing: &dyn Fn() -> bool,
        ) -> Result<i32, RecoveryCancelled> {
            self.fallback(false, closing)
        }
        fn begin_close(&self) {}
        fn is_release_owner(&self) -> bool {
            true
        }
        fn has_prepared_owner(&self) -> bool {
            !self.preparation_only.load(Ordering::Acquire)
        }
        fn rewatch(&self, closing: &dyn Fn() -> bool) -> Result<i32, RecoveryCancelled> {
            self.event("watch");
            if let Some(entered) = self.entered.lock().unwrap().take() {
                entered.send(()).unwrap();
            }
            if let Some(release) = self.release.lock().unwrap().take() {
                receive(&release, "provider action release");
            }
            if closing() {
                return Err(RecoveryCancelled);
            }
            Ok(self.watch_results.lock().unwrap().pop_front().unwrap_or(0))
        }
        fn publish_update(&self) {
            self.event("update");
        }
        fn recover_cookie(&self) -> Result<(bool, i32), RecoveryCancelled> {
            self.event("cookie");
            if self.repeat_cookie.swap(false, Ordering::AcqRel) {
                self.recovery.lock().unwrap().upgrade().unwrap().request();
            }
            Ok((true, self.cookie_error.load(Ordering::Acquire)))
        }
        fn fallback(
            &self,
            reacquire: bool,
            closing: &dyn Fn() -> bool,
        ) -> Result<i32, RecoveryCancelled> {
            if closing() {
                return Err(RecoveryCancelled);
            }
            self.event(if reacquire { "fallback" } else { "release" });
            if self.lose_prepared_on_fallback.swap(false, Ordering::AcqRel) {
                self.preparation_only.store(true, Ordering::Release);
            }
            if self.repeat_fallback.swap(false, Ordering::AcqRel) {
                self.recovery.lock().unwrap().upgrade().unwrap().request();
                return Ok(self.fallback_error.swap(0, Ordering::AcqRel));
            }
            Ok(self.fallback_error.load(Ordering::Acquire))
        }
    }
    fn receive<T>(rx: &mpsc::Receiver<T>, operation: &str) -> T {
        deadline::testkit::recv(rx, operation, WAIT, "writer recovery test")
    }
    fn wait(recovery: &WriterRecovery) {
        let state = recovery.state.lock().unwrap();
        let (_state, deadline) = recovery
            .done
            .wait_timeout_while(state, WAIT, |state| state.running)
            .unwrap();
        if deadline.timed_out() {
            timeout("writer recovery completion", WAIT, "test");
        }
    }
    fn await_event(driver: &Driver, name: &str) {
        let limit = std::time::Instant::now() + WAIT;
        while !driver.events.lock().unwrap().contains(&name) {
            if std::time::Instant::now() >= limit {
                timeout("writer recovery stage", WAIT, name);
            }
            std::thread::yield_now();
        }
    }

    #[test]
    fn public_release_can_join_an_accepted_release_and_receive_its_result() {
        for status in [0, -libc::EIO] {
            let activity = Arc::new(ImageActivity::default());
            let admitted = activity.reserve_write().unwrap();
            let driver = Driver::new();
            driver.fallback_error.store(status, Ordering::Release);
            let recovery = driver.bind(&activity);
            recovery.request_release().unwrap();
            let completion = recovery
                .pending_release()
                .expect("accepted pre-release owner");
            assert!(completion.result.lock().unwrap().is_none());
            drop(admitted);
            wait(&recovery);
            assert_eq!(*completion.result.lock().unwrap(), Some(status));
            assert_eq!(completion.wait(), status);
            assert!(recovery.pending_release().is_none());
        }
    }

    #[test]
    fn committed_close_settles_joined_release_before_operation_drain() {
        let activity = Arc::new(ImageActivity::default());
        let admitted = activity.reserve_write().unwrap();
        let driver = Driver::new();
        let recovery = driver.bind(&activity);
        recovery.request_release().unwrap();
        let completion = recovery.pending_release().unwrap();
        recovery.close();
        assert_eq!(*completion.result.lock().unwrap(), Some(-libc::ESHUTDOWN));
        assert!(driver.events.lock().unwrap().is_empty());
        drop(admitted);
    }

    #[cfg(feature = "experimental-aio")]
    #[test]
    fn cancelled_close_preserves_joined_release_until_resume() {
        let activity = Arc::new(ImageActivity::default());
        let admitted = activity.reserve_write().unwrap();
        let driver = Driver::new();
        let recovery = driver.bind(&activity);
        recovery.request_release().unwrap();
        let completion = recovery.pending_release().unwrap();
        activity.mark_closing().unwrap();
        wait(&recovery);
        assert!(completion.result.lock().unwrap().is_none());
        activity.cancel_close();
        drop(admitted);
        wait(&recovery);
        assert_eq!(*completion.result.lock().unwrap(), Some(0));
        assert_eq!(
            *driver.events.lock().unwrap(),
            ["watch", "update", "cookie", "release"]
        );
    }

    #[test]
    fn cooperative_release_drains_prefix_without_rewatch_or_reacquire() {
        let activity = Arc::new(ImageActivity::default());
        let admitted = activity.reserve_write().unwrap();
        let driver = Driver::new();
        let recovery = driver.bind(&activity);
        recovery.request_release().unwrap();
        assert!(recovery.state.lock().unwrap().running);
        assert!(driver.events.lock().unwrap().is_empty());
        drop(admitted);
        wait(&recovery);
        assert_eq!(*driver.events.lock().unwrap(), ["release"]);
        assert!(activity.reserve_write().is_ok());
    }

    #[test]
    fn release_accepted_during_rewatch_preserves_transport_then_releases_once() {
        let activity = Arc::new(ImageActivity::default());
        let driver = Driver::new();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        *driver.entered.lock().unwrap() = Some(entered_tx);
        *driver.release.lock().unwrap() = Some(release_rx);
        let recovery = driver.bind(&activity);
        recovery.request();
        receive(&entered_rx, "rewatch entry");
        recovery.request_release().unwrap();
        recovery.request_release().unwrap();
        release_tx.send(()).unwrap();
        wait(&recovery);
        assert_eq!(
            *driver.events.lock().unwrap(),
            ["watch", "update", "cookie", "release"]
        );
    }

    #[test]
    fn pending_release_prevents_fallback_from_reacquiring() {
        let activity = Arc::new(ImageActivity::default());
        let driver = Driver::new();
        driver.cookie_error.store(-libc::EIO, Ordering::Release);
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        *driver.entered.lock().unwrap() = Some(entered_tx);
        *driver.release.lock().unwrap() = Some(release_rx);
        let recovery = driver.bind(&activity);
        recovery.request();
        receive(&entered_rx, "rewatch entry");
        recovery.request_release().unwrap();
        release_tx.send(()).unwrap();
        wait(&recovery);
        assert_eq!(
            *driver.events.lock().unwrap(),
            ["watch", "update", "cookie", "release", "release"]
        );
        assert!(!recovery.state.lock().unwrap().fallback_required);
    }

    #[test]
    fn in_place_recovery_does_not_wait_for_existing_serial_operation() {
        let activity = Arc::new(ImageActivity::default());
        let admitted = activity.reserve_write().unwrap();
        let driver = Driver::new();
        let recovery = driver.bind(&activity);
        recovery.request();
        wait(&recovery);
        assert_eq!(
            *driver.events.lock().unwrap(),
            ["watch", "update", "cookie"]
        );
        let (_, fence) = activity.reserve_flush().unwrap();
        assert_eq!(fence, 1);
        drop(admitted);
        assert!(activity.reserve_write().is_ok());
    }

    #[test]
    fn every_cookie_failure_drains_the_prefix_and_enters_full_fallback() {
        for error in [
            -libc::EOPNOTSUPP,
            -libc::EBUSY,
            -libc::EACCES,
            -CEPH_EBLOCKLISTED,
        ] {
            let activity = Arc::new(ImageActivity::default());
            let admitted = activity.reserve_write().unwrap();
            let driver = Driver::new();
            driver.cookie_error.store(error, Ordering::Release);
            let recovery = driver.bind(&activity);
            recovery.request();
            await_event(&driver, "cookie");
            // Metadata/progress reservations remain possible during recovery.
            drop(activity.reserve().unwrap());
            let (_, fence) = activity.reserve_flush().unwrap();
            assert_eq!(fence, 1);
            assert!(!driver.events.lock().unwrap().contains(&"fallback"));
            let queued = Arc::clone(&activity);
            let (tx, rx) = mpsc::channel();
            let thread = std::thread::spawn(move || {
                tx.send(queued.reserve_write().is_ok()).unwrap();
            });
            assert!(rx.try_recv().is_err());
            drop(admitted);
            wait(&recovery);
            assert!(receive(&rx, "new writer after recovery"));
            thread.join().unwrap();
            assert_eq!(
                *driver.events.lock().unwrap(),
                ["watch", "update", "cookie", "fallback"]
            );
        }
    }

    #[test]
    fn terminal_watch_error_survives_cleanup_failure() {
        for error in [-CEPH_EBLOCKLISTED, -libc::ENOENT] {
            let activity = Arc::new(ImageActivity::default());
            let driver = Driver::new();
            driver.watch_results.lock().unwrap().push_back(error);
            driver.fallback_error.store(-libc::EIO, Ordering::Release);
            let recovery = driver.bind(&activity);
            recovery.request();
            wait(&recovery);
            assert!(matches!(activity.reserve_write(), Err(status) if status == error));
            assert!(matches!(recovery.acquire_cohort(), Err(status) if status == error));
            recovery.request();
            assert_eq!(
                *driver.events.lock().unwrap(),
                ["watch", "update", "release"]
            );
        }
    }

    #[test]
    fn actual_cleanup_failure_keeps_new_writes_fenced_with_the_real_error() {
        let activity = Arc::new(ImageActivity::default());
        let driver = Driver::new();
        driver.cookie_error.store(-libc::EBUSY, Ordering::Release);
        driver.fallback_error.store(-libc::EIO, Ordering::Release);
        let recovery = driver.bind(&activity);
        recovery.request();
        wait(&recovery);
        assert!(matches!(activity.reserve_write(), Err(error) if error == -libc::EIO));
    }

    #[test]
    fn error_during_cookie_completion_cannot_be_lost_before_admission_reopens() {
        let activity = Arc::new(ImageActivity::default());
        let driver = Driver::new();
        driver.repeat_cookie.store(true, Ordering::Release);
        let recovery = driver.bind(&activity);
        recovery.request();
        wait(&recovery);
        assert_eq!(
            *driver.events.lock().unwrap(),
            ["watch", "update", "cookie", "watch", "update", "cookie"]
        );
        assert!(activity.reserve_write().is_ok());
    }

    #[test]
    fn new_error_during_failed_fallback_restarts_transport_and_full_restoration() {
        let activity = Arc::new(ImageActivity::default());
        let driver = Driver::new();
        driver.cookie_error.store(-libc::EBUSY, Ordering::Release);
        driver
            .fallback_error
            .store(-libc::ENOTCONN, Ordering::Release);
        driver.repeat_fallback.store(true, Ordering::Release);
        let recovery = driver.bind(&activity);
        recovery.request();
        wait(&recovery);
        assert_eq!(
            *driver.events.lock().unwrap(),
            [
                "watch", "update", "cookie", "fallback", "watch", "update", "fallback"
            ]
        );
        assert!(activity.reserve_write().is_ok());
    }

    #[test]
    fn terminal_transport_cleans_up_without_acquiring_and_retains_terminal_status() {
        for error in [-libc::ENOENT, -CEPH_EBLOCKLISTED] {
            let activity = Arc::new(ImageActivity::default());
            let driver = Driver::new();
            driver.watch_results.lock().unwrap().push_back(error);
            let recovery = driver.bind(&activity);
            recovery.request();
            wait(&recovery);
            assert_eq!(
                *driver.events.lock().unwrap(),
                ["watch", "update", "release"]
            );
            assert!(matches!(activity.reserve_write(), Err(status) if status == error));
            recovery.request();
            assert_eq!(driver.events.lock().unwrap().len(), 3);
        }
    }

    #[test]
    fn close_cancels_a_fallback_fence_before_waiting_for_the_owning_operation() {
        let activity = Arc::new(ImageActivity::default());
        let admitted = activity.reserve_write().unwrap();
        let driver = Driver::new();
        driver.cookie_error.store(-libc::EBUSY, Ordering::Release);
        let recovery = driver.bind(&activity);
        recovery.request();
        await_event(&driver, "cookie");
        recovery.close();
        assert!(!driver.events.lock().unwrap().contains(&"fallback"));
        drop(admitted);
        assert!(matches!(activity.reserve_write(), Err(error) if error == -libc::ESHUTDOWN));
    }

    #[cfg(feature = "experimental-aio")]
    #[test]
    fn cancelled_async_close_restarts_its_cancelled_recovery_without_blocklist_confusion() {
        let activity = Arc::new(ImageActivity::default());
        let driver = Driver::new();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        *driver.entered.lock().unwrap() = Some(entered_tx);
        *driver.release.lock().unwrap() = Some(release_rx);
        let recovery = driver.bind(&activity);
        recovery.request();
        receive(&entered_rx, "rewatch provider entry");
        activity.mark_closing().unwrap();
        release_tx.send(()).unwrap();
        wait(&recovery);
        assert!(!recovery.state.lock().unwrap().terminal);
        activity.cancel_close();
        wait(&recovery);
        assert_eq!(
            *driver.events.lock().unwrap(),
            ["watch", "watch", "update", "cookie"]
        );
        assert!(activity.reserve_write().is_ok());
    }
    #[test]
    fn acquire_coalesces_without_issuing_its_own_serial_write_ticket() {
        let activity = Arc::new(ImageActivity::default());
        let admitted = activity.reserve_write().unwrap();
        let driver = Driver::new();
        driver
            .acquire_results
            .lock()
            .unwrap()
            .push_back(AcquireStep::Complete(0));
        let recovery = driver.bind(&activity);
        let first = recovery.acquire_cohort().unwrap();
        let joined = recovery.acquire_cohort().unwrap();
        assert!(Arc::ptr_eq(&first, &joined));
        assert!(first.result.lock().unwrap().is_none());
        drop(admitted);
        wait(&recovery);
        assert_eq!(first.wait(), 0);
        assert_eq!(joined.wait(), 0);
        assert_eq!(*driver.events.lock().unwrap(), ["acquire"]);
        assert!(activity.reserve_write().is_ok());
    }

    #[test]
    fn peer_hint_during_header_attempt_is_observed_before_request_or_wait() {
        let activity = Arc::new(ImageActivity::default());
        let driver = Driver::new();
        driver
            .acquire_results
            .lock()
            .unwrap()
            .extend([AcquireStep::Contended, AcquireStep::Complete(0)]);
        driver.hint_on_acquire.store(true, Ordering::Release);
        let recovery = driver.bind(&activity);
        let completion = recovery.acquire_cohort().unwrap();
        wait(&recovery);
        assert_eq!(completion.wait(), 0);
        assert_eq!(*driver.events.lock().unwrap(), ["acquire", "acquire"]);
    }

    #[test]
    fn peer_hint_during_notify_does_not_get_lost_before_wait() {
        let activity = Arc::new(ImageActivity::default());
        let driver = Driver::new();
        driver
            .acquire_results
            .lock()
            .unwrap()
            .extend([AcquireStep::Contended, AcquireStep::Complete(0)]);
        driver
            .request_results
            .lock()
            .unwrap()
            .push_back(Ok(RequestStep::Resend(Duration::from_secs(3600))));
        driver.hint_on_request.store(true, Ordering::Release);
        let recovery = driver.bind(&activity);
        let completion = recovery.acquire_cohort().unwrap();
        wait(&recovery);
        assert_eq!(completion.wait(), 0);
        assert_eq!(
            *driver.events.lock().unwrap(),
            ["acquire", "request", "acquire"]
        );
    }

    #[test]
    fn refused_cohort_does_not_poison_a_later_acquisition() {
        let activity = Arc::new(ImageActivity::default());
        let driver = Driver::new();
        driver
            .acquire_results
            .lock()
            .unwrap()
            .extend([AcquireStep::Contended, AcquireStep::Complete(0)]);
        driver
            .request_results
            .lock()
            .unwrap()
            .push_back(Ok(RequestStep::Refused(-libc::EROFS)));
        let recovery = driver.bind(&activity);
        let refused = recovery.acquire_cohort().unwrap();
        wait(&recovery);
        assert_eq!(refused.wait(), -libc::EROFS);
        assert!(activity.reserve_write().is_ok());
        let retried = recovery.acquire_cohort().unwrap();
        assert!(!Arc::ptr_eq(&refused, &retried));
        wait(&recovery);
        assert_eq!(retried.wait(), 0);
        assert_eq!(
            *driver.events.lock().unwrap(),
            ["acquire", "request", "acquire"]
        );
    }

    #[test]
    fn completed_setup_errors_are_not_reclassified_as_header_contention_or_sticky_fences() {
        for status in [
            -libc::EBUSY,
            -libc::EAGAIN,
            -libc::ENOENT,
            -libc::EOVERFLOW,
            -libc::EIO,
        ] {
            let activity = Arc::new(ImageActivity::default());
            let driver = Driver::new();
            driver
                .acquire_results
                .lock()
                .unwrap()
                .push_back(AcquireStep::Complete(status));
            let recovery = driver.bind(&activity);
            let completion = recovery.acquire_cohort().unwrap();
            wait(&recovery);
            assert_eq!(completion.wait(), status);
            assert_eq!(*driver.events.lock().unwrap(), ["acquire"]);
            assert!(activity.reserve_write().is_ok());
        }
    }

    #[test]
    fn blocked_acquisition_retains_the_connection_fence_for_later_requests() {
        let activity = Arc::new(ImageActivity::default());
        let driver = Driver::new();
        driver
            .acquire_results
            .lock()
            .unwrap()
            .push_back(AcquireStep::Complete(-CEPH_EBLOCKLISTED));
        let recovery = driver.bind(&activity);
        let completion = recovery.acquire_cohort().unwrap();
        wait(&recovery);
        assert_eq!(completion.wait(), -CEPH_EBLOCKLISTED);
        assert!(matches!(activity.reserve_write(), Err(status) if status == -CEPH_EBLOCKLISTED));
        assert!(matches!(recovery.acquire_cohort(), Err(status) if status == -CEPH_EBLOCKLISTED));
    }

    #[test]
    fn deliberate_resend_timer_repeats_notify_without_repeating_class_attempt() {
        let activity = Arc::new(ImageActivity::default());
        let driver = Driver::new();
        driver
            .acquire_results
            .lock()
            .unwrap()
            .extend([AcquireStep::Contended, AcquireStep::Complete(0)]);
        driver.request_results.lock().unwrap().extend([
            Ok(RequestStep::Resend(Duration::ZERO)),
            Ok(RequestStep::Recheck),
        ]);
        let recovery = driver.bind(&activity);
        let completion = recovery.acquire_cohort().unwrap();
        wait(&recovery);
        assert_eq!(completion.wait(), 0);
        assert_eq!(
            *driver.events.lock().unwrap(),
            ["acquire", "request", "request", "acquire"]
        );
    }

    #[test]
    fn rewatch_interrupts_peer_wait_and_preserves_the_acquire_cohort() {
        let activity = Arc::new(ImageActivity::default());
        let driver = Driver::new();
        driver
            .acquire_results
            .lock()
            .unwrap()
            .extend([AcquireStep::Contended, AcquireStep::Complete(0)]);
        driver
            .request_results
            .lock()
            .unwrap()
            .push_back(Ok(RequestStep::Resend(Duration::from_secs(3600))));
        let recovery = driver.bind(&activity);
        let completion = recovery.acquire_cohort().unwrap();
        await_event(&driver, "request");
        recovery.request();
        wait(&recovery);
        assert_eq!(completion.wait(), 0);
        assert_eq!(
            *driver.events.lock().unwrap(),
            ["acquire", "request", "watch", "update", "cookie", "acquire"]
        );
    }

    #[test]
    fn close_interrupts_long_peer_wait_and_settles_its_cohort() {
        let activity = Arc::new(ImageActivity::default());
        let driver = Driver::new();
        driver
            .acquire_results
            .lock()
            .unwrap()
            .push_back(AcquireStep::Contended);
        driver
            .request_results
            .lock()
            .unwrap()
            .push_back(Ok(RequestStep::Resend(Duration::from_secs(3600))));
        let recovery = driver.bind(&activity);
        let completion = recovery.acquire_cohort().unwrap();
        await_event(&driver, "request");
        recovery.close();
        assert_eq!(completion.wait(), -libc::ESHUTDOWN);
        assert!(matches!(recovery.acquire_cohort(), Err(status) if status == -libc::ESHUTDOWN));
    }

    #[test]
    fn selecting_snapshot_interrupts_head_acquisition_without_poisoning_head_retry() {
        let activity = Arc::new(ImageActivity::default());
        let driver = Driver::new();
        driver
            .acquire_results
            .lock()
            .unwrap()
            .extend([AcquireStep::Contended, AcquireStep::Complete(0)]);
        driver
            .request_results
            .lock()
            .unwrap()
            .push_back(Ok(RequestStep::Resend(Duration::from_secs(3600))));
        let recovery = driver.bind(&activity);
        let completion = recovery.acquire_cohort().unwrap();
        await_event(&driver, "request");
        activity.select_snapshot_after_writes();
        wait(&recovery);
        assert_eq!(completion.wait(), -libc::EINVAL);
        activity.select_head();
        let retried = recovery.acquire_cohort().unwrap();
        wait(&recovery);
        assert_eq!(retried.wait(), 0);
    }

    #[test]
    fn release_queued_during_acquisition_does_not_cause_compensating_reacquisition() {
        let activity = Arc::new(ImageActivity::default());
        let driver = Driver::new();
        driver
            .acquire_results
            .lock()
            .unwrap()
            .push_back(AcquireStep::Complete(0));
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        *driver.entered.lock().unwrap() = Some(entered_tx);
        *driver.release.lock().unwrap() = Some(release_rx);
        let recovery = driver.bind(&activity);
        let completion = recovery.acquire_cohort().unwrap();
        receive(&entered_rx, "header preparation entry");
        let (result_tx, result_rx) = mpsc::channel();
        let releasing = Arc::clone(&recovery);
        let release =
            std::thread::spawn(move || result_tx.send(releasing.release_explicit()).unwrap());
        await_event(&driver, "explicit-release");
        release_tx.send(()).unwrap();
        assert_eq!(receive(&result_rx, "queued explicit release"), 0);
        release.join().unwrap();
        wait(&recovery);
        assert_eq!(completion.wait(), 0);
        assert_eq!(
            *driver.events.lock().unwrap(),
            ["acquire", "explicit-release", "release"]
        );
    }

    #[test]
    fn explicit_release_can_retry_a_retained_cleanup_error() {
        let activity = Arc::new(ImageActivity::default());
        let driver = Driver::new();
        driver.fallback_error.store(-libc::EIO, Ordering::Release);
        let recovery = driver.bind(&activity);
        recovery.request_release().unwrap();
        wait(&recovery);
        assert!(matches!(activity.reserve_write(), Err(status) if status == -libc::EIO));
        driver.fallback_error.store(0, Ordering::Release);
        assert_eq!(recovery.release_explicit(), 0);
        wait(&recovery);
        assert!(activity.reserve_write().is_ok());
    }

    #[test]
    fn launch_error_reaches_all_cohorts_without_poisoning_ordinary_acquire() {
        let activity = Arc::new(ImageActivity::default());
        let driver = Driver::new();
        let recovery = driver.bind(&activity);
        let completion = Arc::new(OwnerCompletion::default());
        activity.begin_writer_recovery().unwrap();
        {
            let mut state = recovery.state.lock().unwrap();
            state.running = true;
            state.acquire_completion = Some(Arc::clone(&completion));
        }
        recovery.launch_failed(&activity, -libc::EAGAIN);
        assert_eq!(completion.wait(), -libc::EAGAIN);
        assert!(activity.reserve_write().is_ok());
        let completion = Arc::new(OwnerCompletion::default());
        activity.begin_writer_recovery().unwrap();
        {
            let mut state = recovery.state.lock().unwrap();
            state.running = true;
            state.release_requested = true;
            state.release_completion = Some(Arc::clone(&completion));
        }
        recovery.launch_failed(&activity, -libc::ENOMEM);
        assert_eq!(completion.wait(), -libc::ENOMEM);
        assert_eq!(driver.work_error.load(Ordering::Acquire), -libc::ENOMEM);
        assert!(matches!(activity.reserve_write(), Err(status) if status == -libc::ENOMEM));
    }

    #[test]
    fn local_hint_generation_overflow_is_terminal_instead_of_wrapping() {
        let activity = Arc::new(ImageActivity::default());
        let driver = Driver::new();
        let recovery = driver.bind(&activity);
        recovery.state.lock().unwrap().hint_generation = u64::MAX;
        recovery.wake();
        assert!(matches!(recovery.acquire_cohort(), Err(status) if status == -libc::EOVERFLOW));
    }
    #[cfg(feature = "experimental-aio")]
    #[test]
    fn failed_provisional_close_resumes_the_original_acquire_cohort() {
        let activity = Arc::new(ImageActivity::default());
        let driver = Driver::new();
        driver
            .acquire_results
            .lock()
            .unwrap()
            .extend([AcquireStep::Contended, AcquireStep::Complete(0)]);
        driver
            .request_results
            .lock()
            .unwrap()
            .push_back(Ok(RequestStep::Resend(Duration::from_secs(3600))));
        let recovery = driver.bind(&activity);
        let completion = recovery.acquire_cohort().unwrap();
        await_event(&driver, "request");
        activity.mark_closing().unwrap();
        wait(&recovery);
        assert!(completion.result.lock().unwrap().is_none());
        activity.cancel_close();
        wait(&recovery);
        assert_eq!(completion.wait(), 0);
        assert_eq!(
            *driver.events.lock().unwrap(),
            ["acquire", "request", "watch", "update", "cookie", "acquire"]
        );
    }
    #[test]
    fn recovering_failed_preparation_cleans_up_without_granting_data_ownership() {
        let activity = Arc::new(ImageActivity::default());
        let driver = Driver::new();
        driver.preparation_only.store(true, Ordering::Release);
        driver.cookie_error.store(-libc::EIO, Ordering::Release);
        let recovery = driver.bind(&activity);
        recovery.request();
        wait(&recovery);
        assert_eq!(
            *driver.events.lock().unwrap(),
            ["watch", "update", "cookie", "release"]
        );
        assert!(activity.reserve_write().is_ok());
    }
    #[test]
    fn failed_restoration_retains_original_acquire_intent_after_old_leases_are_gone() {
        let activity = Arc::new(ImageActivity::default());
        let driver = Driver::new();
        driver.cookie_error.store(-libc::EIO, Ordering::Release);
        driver
            .fallback_error
            .store(-libc::ENOTCONN, Ordering::Release);
        driver
            .lose_prepared_on_fallback
            .store(true, Ordering::Release);
        driver.repeat_fallback.store(true, Ordering::Release);
        let recovery = driver.bind(&activity);
        recovery.request();
        wait(&recovery);
        assert_eq!(
            *driver.events.lock().unwrap(),
            [
                "watch", "update", "cookie", "fallback", "watch", "update", "fallback"
            ]
        );
        assert!(!recovery.state.lock().unwrap().fallback_required);
        assert!(activity.reserve_write().is_ok());
    }
    #[test]
    fn image_close_drops_recovery_registry_lock_before_close_wakes_the_same_activity() {
        let activity = Arc::new(ImageActivity::default());
        let driver = Driver::new();
        let recovery = driver.bind(&activity);
        let closing = Arc::clone(&activity);
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            closing.close_and_wait_operations();
            tx.send(()).unwrap();
        });
        receive(&rx, "image close with installed owner coordinator");
        thread.join().unwrap();
        assert!(recovery.state.lock().unwrap().closing);
    }
}
