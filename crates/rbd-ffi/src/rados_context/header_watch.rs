// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Shared writer fencing and local-update delivery for one header registration.

use super::image_updates::{ImageUpdates, UpdateAck};
use super::{
    ContextError, ImageHeadObservation, ImageHeadObserveError, ManagedOwner, NotifyAck,
    RadosContextPair, SetNamespace, Symbols, contain_callback_panic, decode_notification,
};
use rustyrados::diag;
use std::{
    collections::HashMap,
    ffi::{CString, c_char, c_void},
    ptr,
    sync::{
        Arc, Condvar, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering},
    },
};

const CLOSING: usize = 1 << (usize::BITS - 1);
const ACK_PENDING: usize = 1 << (usize::BITS - 2);
const WRITE_COUNT: usize = ACK_PENDING - 1;

fn effective_retirement_unwatch(unwatch: i32, header_gone: bool) -> i32 {
    if header_gone && unwatch == -libc::ENOENT {
        0
    } else {
        unwatch
    }
}

// A closed request table has no pending or future forwarded requests whose
// identity needs updating. Data writes may still require watch recovery.
fn rewatch_admin_requests(
    requests: &rustyrbd::AdminRequests,
    client: rustyrbd::LockClientId,
) -> Result<(), rustyrbd::AdminRequestError> {
    match requests.rewatch(client) {
        Ok(_) | Err(rustyrbd::AdminRequestError::Closed) => Ok(()),
        Err(error) => Err(error),
    }
}

type Notify = Option<unsafe extern "C-unwind" fn(*mut c_void, u64, u64, u64, *mut c_void, usize)>;
type WatchError = Option<unsafe extern "C-unwind" fn(*mut c_void, u64, i32)>;
/// Provider watch entry points are C++-implemented librados calls that
/// allocate, so they are declared `C-unwind`: a provider exception unwinds
/// through these frames in a defined way and terminates at the nearest
/// containment point (doc/adr/0745-rbd-provider-foreign-boundary.md).
type Watch3 = unsafe extern "C-unwind" fn(
    *mut c_void,
    *const c_char,
    *mut u64,
    Notify,
    WatchError,
    u32,
    *mut c_void,
) -> i32;
type Unwatch2 = unsafe extern "C-unwind" fn(*mut c_void, u64) -> i32;
type WatchFlush = unsafe extern "C-unwind" fn(*mut c_void) -> i32;
type WatchCheck = unsafe extern "C-unwind" fn(*mut c_void, u64) -> i32;

#[derive(Clone, Copy)]
struct WatchFns {
    watch: Watch3,
    unwatch: Unwatch2,
    flush: WatchFlush,
    check: WatchCheck,
    ack: NotifyAck,
}

impl WatchFns {
    unsafe fn load(symbols: &Symbols) -> Result<Self, ContextError> {
        Ok(Self {
            watch: unsafe { symbols.get(b"rados_watch3\0")? },
            unwatch: unsafe { symbols.get(b"rados_unwatch2\0")? },
            flush: unsafe { symbols.get(b"rados_watch_flush\0")? },
            check: unsafe { symbols.get(b"rados_watch_check\0")? },
            ack: unsafe { symbols.get(b"rados_notify_ack\0")? },
        })
    }
}

// The no-op provider callbacks of the WP-5 S5 test watch
// ([`HeaderWatch::for_test_healthy`]).
#[cfg(test)]
unsafe extern "C-unwind" fn test_watch(
    _io: *mut c_void,
    _object: *const c_char,
    _cookie: *mut u64,
    _notify: Notify,
    _error: WatchError,
    _timeout: u32,
    _arg: *mut c_void,
) -> i32 {
    0
}
#[cfg(test)]
unsafe extern "C-unwind" fn test_unwatch(_io: *mut c_void, _cookie: u64) -> i32 {
    0
}
#[cfg(test)]
unsafe extern "C-unwind" fn test_flush(_io: *mut c_void) -> i32 {
    0
}
#[cfg(test)]
unsafe extern "C-unwind" fn test_check(_io: *mut c_void, _cookie: u64) -> i32 {
    0
}
#[cfg(test)]
unsafe extern "C-unwind" fn test_ack(
    _io: *mut c_void,
    _object: *const c_char,
    _notify_id: u64,
    _cookie: u64,
    _payload: *const c_char,
    _length: i32,
) -> i32 {
    0
}
#[cfg(test)]
unsafe extern "C" fn test_destroy(_io: *mut c_void) {}

#[derive(Clone, Copy)]
enum WatchProtocol {
    ImageHeader,
    Metadata,
}

/// The head observation source of a watched image header, decided once at
/// registration (doc/spec/rustyrbd/ffi-format1-image.md "Writable open").
/// Format-2 watches `rbd_header.<id>` and observes by image ID; format-1
/// watches `<name>.rbd` and observes by image name through the legacy head
/// source. Metadata watches carry no head source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeadSource {
    V2,
    Legacy,
}

/// The administrative mutation an entry point is about to run. Every admin
/// entry passes its own operation to [`HeadSource::admin_admission`], which
/// owns the ONE format-1 decision: the addendum's table row per operation
/// (doc/spec/rustyrbd/ffi-format1-image.md, "Public C calls that mutate (or
/// could mutate) a v1 image").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminOp {
    MetadataSet,
    MetadataRemove,
    Sparsify,
    UpdateFeatures,
    Flatten,
    RebuildObjectMap,
    CheckObjectMap,
    SnapProtect,
    SnapUnprotect,
    SnapCreate,
    SnapRemove,
    SnapRename,
    SnapRollback,
    SnapSetLimit,
    Resize,
    ImageRename,
    Migrate,
    Lock,
    EncryptionFormat,
    EncryptionLoad,
    MirrorImageEnableJournal,
    MirrorImageEnableSnapshot,
    MirrorImageDisable,
    MirrorImagePromote,
    MirrorImageDemote,
    MirrorImageResync,
    MirrorImageCreateSnapshot,
}

impl HeadSource {
    /// The header object of this head source: `<name>.rbd` for a `Legacy`
    /// head (a v1 image is keyed by its name) and `rbd_header.<image_id>` for
    /// a `V2` head. Header class calls of a writable format-1 image target
    /// this object with an empty SnapContext (write path addendum, "Common
    /// rules for every v1 mutation").
    pub fn header_object(self, image_id: &[u8]) -> Result<CString, std::ffi::c_int> {
        use rustyrbd::migration_terminal::{ImageFormat, ImageRef};
        // The one header-name rule: `ImageRef::header_object_name`.
        let image = match self {
            HeadSource::Legacy => ImageRef {
                format: ImageFormat::V1,
                name: image_id.to_vec(),
                ..Default::default()
            },
            HeadSource::V2 => ImageRef::by_id(image_id),
        };
        CString::new(image.header_object_name()).map_err(|_| -libc::EINVAL)
    }
    /// The format-1 admission of one administrative mutation (WP-5 S4/S9).
    /// A `V2` head always proceeds; a `Legacy` head answers through
    /// [`legacy_admission`] before any RADOS write or class call. A v1 writer
    /// uses its NAME as image ID, so a v2 mutation path would target
    /// `rbd_header.<name>` and the objects of a `rbd_id`-less image.
    pub fn admin_admission(self, op: AdminOp) -> AdminAdmission {
        match self {
            HeadSource::V2 => AdminAdmission::Proceed,
            HeadSource::Legacy => legacy_admission(op),
        }
    }
}

/// One row's format-1 answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminAdmission {
    /// The shared implementation runs: either the row is implemented for a
    /// format-1 head, or the shared path already produces the stock result in
    /// stock order.
    Proceed,
    /// The entry answers this status without touching storage. `0` is the
    /// stock success result of a row that has nothing to do on a format-1 head
    /// (it has no mirror record); any other value is the stock errno.
    Answer(std::ffi::c_int),
}

/// One line per operation: the stock v21.2.0 result on a writable format-1
/// head (write path addendum table). Operations the shared code already
/// answers in stock order proceed and the caller returns that errno.
fn legacy_admission(op: AdminOp) -> AdminAdmission {
    use AdminOp::*;
    match op {
        // Implemented for format 1: class calls on `<name>.rbd`, the snapshot
        // mutations (S6), `rbd.sparsify` on the 12-hex data objects, and
        // resize (the one header WRITE at offset 80, WP-5 S5).
        MetadataSet | MetadataRemove | Sparsify | Resize | SnapCreate | SnapRemove | SnapRename
        | SnapRollback | SnapSetLimit => AdminAdmission::Proceed,
        // Implemented for format 1 as well: `rbd_rename` (WP-5 S7) and the
        // migration lifecycle of a format-1 source (WP-7 S4). A v1 head has
        // no managed lock, so the shared driver's local route executes them;
        // nothing is forwarded and no owner epoch exists.
        ImageRename | Migrate => AdminAdmission::Proceed,
        // Check rows whose stock result the shared path already produces:
        // flatten has no parent (`-EINVAL`), a rebuild has no OBJECT_MAP
        // (`-EINVAL`), protect lacks LAYERING (`-ENOSYS`) and unprotect of an
        // existing v1 snapshot is `-EINVAL` (`-ENOENT` when missing), and the
        // managed-lock probe answers "no lock" for a head without features.
        Flatten | RebuildObjectMap | SnapProtect | SnapUnprotect | Lock => AdminAdmission::Proceed,
        // Check rows with one constant stock errno.
        UpdateFeatures => AdminAdmission::Answer(-libc::EINVAL),
        // OPEN-2, measured against classic v21.2.0 by the `format1-admin` live
        // gate. A v1 image has no mirror record, so disable is the reference's
        // success no-op; the snapshot-mode enable fails while resolving the
        // empty image ID, and the other rows answer `-EINVAL`.
        MirrorImageDisable => AdminAdmission::Answer(0),
        MirrorImageEnableSnapshot => AdminAdmission::Answer(-libc::ENOENT),
        MirrorImageEnableJournal
        | MirrorImagePromote
        | MirrorImageDemote
        | MirrorImageResync
        | MirrorImageCreateSnapshot => AdminAdmission::Answer(-libc::EINVAL),
        // OPEN-3: the reference has no v1 guard; format writes the LUKS header
        // through image I/O and load reads it back, so own runs the same
        // shared path on the name-keyed data objects.
        EncryptionFormat | EncryptionLoad => AdminAdmission::Proceed,
        // `check_object_map` requires the OBJECT_MAP feature before anything
        // else (cxx-abi.md "check_object_map" step 1), so a v1 image answers
        // the constant `-EINVAL`: no refresh, no read-only check, no class
        // call and no write, matching stock's order.
        CheckObjectMap => AdminAdmission::Answer(-libc::EINVAL),
    }
}

struct ClientIdentity {
    cluster: usize,
    instance: unsafe extern "C" fn(*mut c_void) -> u64,
}

struct WatchState {
    protocol: WatchProtocol,
    io: usize,
    object: CString,
    head_source: Option<HeadSource>,
    ack: NotifyAck,
    generation: AtomicU64,
    loss_status: AtomicI32,
    transport_lost: AtomicBool,
    managed: Arc<ManagedOwner>,
    identity: OnceLock<ClientIdentity>,
    current_cookie: AtomicU64,
    recovery: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    gate: AtomicUsize,
    pending_acks: Mutex<Vec<PendingAck>>,
    updates: Mutex<Option<Arc<ImageUpdates>>>,
    admin: Mutex<Option<std::sync::Weak<super::AdminService>>>,
    admin_requests: Mutex<Option<Arc<rustyrbd::AdminRequests>>>,
    pending_callbacks: AtomicUsize,
    close_wait: Mutex<()>,
    close_ready: Condvar,
}

#[derive(Clone, Copy)]
struct PendingAck {
    notify_id: u64,
    cookie: u64,
    response: Option<i32>,
}

/// Callback-side ownership of one notification; the writer gate owns any
/// deferred ACK after this branch completes. Close drains both owners.
pub(super) struct HeaderUpdateAck {
    state: Arc<WatchState>,
    notification: Option<PendingAck>,
}
/// Releases one accepted notification on return and on unwinding: a provider
/// exception inside the ACK must not leave close waiting for a callback that
/// will never return.
struct CallbackRelease<'a>(&'a WatchState);
impl Drop for CallbackRelease<'_> {
    fn drop(&mut self) {
        self.0.pending_callbacks.fetch_sub(1, Ordering::AcqRel);
        let _guard = self.0.close_wait.lock().unwrap_or_else(|p| p.into_inner());
        self.0.close_ready.notify_all();
    }
}

impl HeaderUpdateAck {
    /// Admin acceptance/final legacy responses bypass the DATA update gate.
    pub(super) fn respond_direct(mut self, response: Option<i32>) {
        if let Some(mut notification) = self.notification.take() {
            notification.response = response;
            let _release = CallbackRelease(&self.state);
            self.state.send_ack(notification);
        }
    }
    pub(super) fn respond_blocked(mut self) {
        if let Some(mut notification) = self.notification.take() {
            // A closing/blocked notification is not an accepted metadata
            // operation. Its EMPTY response must bypass the DATA write gate.
            notification.response = None;
            let _release = CallbackRelease(&self.state);
            self.state.send_ack(notification);
        }
    }
    pub(super) fn respond(mut self, response: Option<i32>) {
        self.finish(response);
    }
    pub(super) fn discard(mut self) {
        if self.notification.take().is_some() {
            self.state.pending_callbacks.fetch_sub(1, Ordering::AcqRel);
            let _guard = self
                .state
                .close_wait
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            self.state.close_ready.notify_all();
        }
    }
    fn finish(&mut self, response: Option<i32>) {
        let Some(mut notification) = self.notification.take() else {
            return;
        };
        notification.response = response;
        let _release = CallbackRelease(&self.state);
        self.state.defer_ack(notification);
    }
}
impl Drop for HeaderUpdateAck {
    fn drop(&mut self) {
        self.finish(Some(-libc::EIO));
    }
}

impl WatchState {
    fn current_client(&self) -> rustyrbd::LockClientId {
        self.identity
            .get()
            .map_or_else(rustyrbd::LockClientId::default, |identity| {
                rustyrbd::LockClientId {
                    instance: unsafe { (identity.instance)(identity.cluster as *mut c_void) },
                    watch_cookie: self.current_cookie.load(Ordering::Acquire),
                }
            })
    }
    fn record_loss(&self, status: i32, source: &str, cookie: Option<u64>) {
        self.managed.observe_watch_error(status);
        if self
            .loss_status
            .compare_exchange(0, status, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            diag!(
                "WARNING RBD header watch failure (source={source}, status={status}, cookie={cookie:?}, object={:?})",
                self.object
            );
        }
    }

    fn request_recovery(&self) {
        self.managed.lost_watch();
        if !self.transport_lost.swap(true, Ordering::AcqRel)
            && self
                .generation
                .try_update(Ordering::AcqRel, Ordering::Acquire, |generation| {
                    generation.checked_add(1)
                })
                .is_err()
        {
            self.loss_status.store(-libc::EOVERFLOW, Ordering::Release);
        }
        let recover = self
            .recovery
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(recover) = recover {
            recover();
        }
    }

    fn lock_pending(&self) -> std::sync::MutexGuard<'_, Vec<PendingAck>> {
        self.pending_acks
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn send_ack(&self, notification: PendingAck) {
        let response = notification.response.map(rustyrbd::encode_notify_response);
        let payload = response
            .as_ref()
            .map_or(ptr::null(), |bytes| bytes.as_ptr().cast());
        let length = response.as_ref().map_or(0, |_| 10);
        let status = unsafe {
            (self.ack)(
                self.io as *mut c_void,
                self.object.as_ptr(),
                notification.notify_id,
                notification.cookie,
                payload,
                length,
            )
        };
        if status != 0 {
            diag!(
                "WARNING RBD header notify ACK submission failed (status={status}, cookie={}, notify_id={}, object={:?})",
                notification.cookie,
                notification.notify_id,
                self.object
            );
        }
    }

    fn send_acks(&self, pending: Vec<PendingAck>) {
        for notification in pending {
            self.send_ack(notification);
        }
    }

    fn notify(self: &Arc<Self>, notify_id: u64, cookie: u64) {
        let updates = self
            .updates
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        {
            // Serialize accepted callback ownership with close sealing the gate.
            let _queue = self.lock_pending();
            if self.gate.load(Ordering::Acquire) & CLOSING != 0 {
                drop(_queue);
                self.send_ack(PendingAck {
                    notify_id,
                    cookie,
                    response: None,
                });
                return;
            }
            self.generation.fetch_add(1, Ordering::AcqRel);
            self.pending_callbacks.fetch_add(1, Ordering::AcqRel);
        }
        let notification = PendingAck {
            notify_id,
            cookie,
            response: matches!(self.protocol, WatchProtocol::ImageHeader).then_some(0),
        };
        let ack = HeaderUpdateAck {
            state: Arc::clone(self),
            notification: Some(notification),
        };
        if let Some(updates) = updates {
            // Queue rejection settles the owned ACK with EIO; a closing local
            // image settles it with an empty response. Neither leaves a count.
            if let Err(status) = updates.queue_update(Some(UpdateAck::Header(ack))) {
                diag!("WARNING RBD header update callback admission failed ({status})");
            }
        } else {
            ack.respond(notification.response);
        }
    }

    fn admin_request(self: &Arc<Self>, opcode: u32, payload: &[u8], notify_id: u64, cookie: u64) {
        let empty = PendingAck {
            notify_id,
            cookie,
            response: None,
        };
        // Only an admitting owner answers; every other receiver (non-owner,
        // zero-status block) acknowledges empty before looking at the
        // payload, so a malformed request never draws a non-owner error.
        let admission = self.managed.admin_admission();
        if admission != Ok(true) {
            self.send_ack(PendingAck {
                response: admission.err(),
                ..empty
            });
            return;
        }
        let id = match rustyrbd::decode_admin_notify(payload) {
            Ok(rustyrbd::AdminNotify::Request { id, .. }) => id,
            _ => {
                self.send_ack(PendingAck {
                    response: Some(-libc::EINVAL),
                    ..empty
                });
                return;
            }
        };
        if !id.is_zero() && id.client == self.current_client() {
            self.send_ack(PendingAck {
                response: Some(-crate::ERESTART),
                ..empty
            });
            return;
        }
        let Some(service) = self
            .admin
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .and_then(std::sync::Weak::upgrade)
        else {
            self.send_ack(empty);
            return;
        };
        {
            let _queue = self.lock_pending();
            if self.gate.load(Ordering::Acquire) & CLOSING != 0 {
                drop(_queue);
                self.send_ack(empty);
                return;
            }
            self.pending_callbacks.fetch_add(1, Ordering::AcqRel);
        }
        service.submit(
            opcode,
            id,
            payload,
            HeaderUpdateAck {
                state: Arc::clone(self),
                notification: Some(empty),
            },
        );
    }

    fn admin_reply(&self, opcode: u32, payload: &[u8], notify_id: u64, cookie: u64) {
        let ack = PendingAck {
            notify_id,
            cookie,
            response: None,
        };
        let requests = self
            .admin_requests
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let Some(requests) = requests else {
            self.send_ack(ack);
            return;
        };
        match rustyrbd::decode_admin_notify(payload) {
            Ok(rustyrbd::AdminNotify::Progress { id, offset, total }) if opcode == 4 => {
                if let Err(error) = requests.progress(id, offset, total, std::time::Instant::now())
                {
                    diag!("WARNING malformed RBD admin progress identity: {error:?}");
                }
            }
            Ok(rustyrbd::AdminNotify::Complete { id, result }) if opcode == 5 => {
                requests.complete(id, result);
            }
            Err(error) => diag!("WARNING malformed RBD admin reply: {error}"),
            _ => diag!("WARNING mismatched RBD admin reply opcode {opcode}"),
        }
        self.send_ack(ack);
    }

    fn quiesce(self: &Arc<Self>, id: rustyrbd::AsyncRequestId, notify_id: u64, cookie: u64) {
        let updates = self
            .updates
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let Some(updates) = updates else {
            self.send_ack(PendingAck {
                notify_id,
                cookie,
                response: None,
            });
            return;
        };
        {
            let _queue = self.lock_pending();
            if self.gate.load(Ordering::Acquire) & CLOSING != 0 {
                drop(_queue);
                self.send_ack(PendingAck {
                    notify_id,
                    cookie,
                    response: None,
                });
                return;
            }
            self.pending_callbacks.fetch_add(1, Ordering::AcqRel);
        }
        updates.quiesce(
            id,
            UpdateAck::Header(HeaderUpdateAck {
                state: Arc::clone(self),
                notification: Some(PendingAck {
                    notify_id,
                    cookie,
                    response: None,
                }),
            }),
        );
    }

    fn defer_ack(&self, notification: PendingAck) {
        let pending = {
            let mut queue = self.lock_pending();
            if queue.try_reserve(1).is_err() {
                self.record_loss(-libc::ENOMEM, "defer_ack", Some(notification.cookie));
                return;
            }
            queue.push(notification);
            let previous = self.gate.fetch_or(ACK_PENDING, Ordering::AcqRel);
            if previous & WRITE_COUNT != 0 {
                return;
            }
            self.gate.fetch_and(!ACK_PENDING, Ordering::AcqRel);
            std::mem::take(&mut *queue)
        };
        self.send_acks(pending);
    }

    fn release_write(&self) {
        loop {
            let current = self.gate.load(Ordering::Acquire);
            let count = current & WRITE_COUNT;
            debug_assert!(count != 0);
            if current & ACK_PENDING == 0 {
                if self
                    .gate
                    .compare_exchange_weak(
                        current,
                        current - 1,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    if count == 1 && current & CLOSING != 0 {
                        let _guard = self.close_wait.lock().unwrap_or_else(|p| p.into_inner());
                        self.close_ready.notify_all();
                    }
                    return;
                }
                continue;
            }
            let pending = {
                let mut queue = self.lock_pending();
                let current = self.gate.load(Ordering::Acquire);
                if current & ACK_PENDING == 0 {
                    continue;
                }
                if current & WRITE_COUNT > 1 {
                    if self
                        .gate
                        .compare_exchange_weak(
                            current,
                            current - 1,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_ok()
                    {
                        return;
                    }
                    continue;
                }
                self.gate.fetch_and(!ACK_PENDING, Ordering::AcqRel);
                std::mem::take(&mut *queue)
            };
            // Keep the final write counted until its deferred ACKs finish.
            self.send_acks(pending);
        }
    }

    fn begin_close(&self) {
        self.seal_close();
        self.wait_closed_callbacks();
    }

    /// Stop lock/recovery admission without waiting for the callback strand.
    /// Retirement keeps the header lease separately until object removal has
    /// completed; sealing this watch never releases that lease.
    fn seal_close(&self) {
        self.managed.close();
        {
            let _queue = self.lock_pending();
            self.gate.fetch_or(CLOSING, Ordering::AcqRel);
        }
    }

    fn wait_closed_callbacks(&self) {
        let mut guard = self.close_wait.lock().unwrap_or_else(|p| p.into_inner());
        while self.gate.load(Ordering::Acquire) & WRITE_COUNT != 0
            || self.pending_callbacks.load(Ordering::Acquire) != 0
        {
            guard = self
                .close_ready
                .wait(guard)
                .unwrap_or_else(|p| p.into_inner());
        }
    }
}

type Registry = HashMap<usize, Arc<WatchState>>;
static WATCHES: OnceLock<Mutex<Registry>> = OnceLock::new();
static NEXT_TOKEN: AtomicUsize = AtomicUsize::new(1);

fn registry() -> &'static Mutex<Registry> {
    WATCHES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn lock_registry() -> std::sync::MutexGuard<'static, Registry> {
    registry()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
}

fn state_for(arg: *mut c_void) -> Option<Arc<WatchState>> {
    lock_registry().get(&(arg as usize)).cloned()
}

unsafe extern "C-unwind" fn notified(
    arg: *mut c_void,
    notify_id: u64,
    cookie: u64,
    _notifier: u64,
    payload: *mut c_void,
    length: usize,
) {
    let Some(state) = state_for(arg) else {
        return;
    };
    let panicked = contain_callback_panic("header_notification", || unsafe {
        handle_notification(Arc::clone(&state), notify_id, cookie, payload, length)
    });
    if panicked {
        state.record_loss(-libc::EIO, "callback_panic", Some(cookie));
        state.request_recovery();
    }
}

/// Called from provider C++ frames, so a Rust panic is contained here and the
/// watch is marked lost for recovery; a provider exception from the ACK call is
/// fatal at the runtime's containment point and never becomes a fabricated ACK
/// (doc/adr/0745-rbd-provider-foreign-boundary.md).
unsafe fn handle_notification(
    state: Arc<WatchState>,
    notify_id: u64,
    cookie: u64,
    payload: *mut c_void,
    length: usize,
) {
    if state.gate.load(Ordering::Acquire) & CLOSING != 0 {
        state.send_ack(PendingAck {
            notify_id,
            cookie,
            response: None,
        });
        return;
    }
    if matches!(state.protocol, WatchProtocol::Metadata) {
        state.notify(notify_id, cookie);
        return;
    }
    match unsafe { decode_notification(payload, length) } {
        Ok(rustyrbd::HeaderNotify::HeaderUpdate) => state.notify(notify_id, cookie),
        Ok(rustyrbd::HeaderNotify::Other(opcode @ (6..=17 | 20))) => {
            let bytes = unsafe { std::slice::from_raw_parts(payload.cast::<u8>(), length) };
            state.admin_request(opcode, bytes, notify_id, cookie);
        }
        Ok(rustyrbd::HeaderNotify::Other(opcode @ (4 | 5))) => {
            let bytes = unsafe { std::slice::from_raw_parts(payload.cast::<u8>(), length) };
            state.admin_reply(opcode, bytes, notify_id, cookie);
        }
        Ok(rustyrbd::HeaderNotify::Other(18 | 19)) => {
            // Header decoding above has validated the pointer, length and
            // envelope. Only the copied identity escapes this callback.
            let bytes = unsafe { std::slice::from_raw_parts(payload.cast::<u8>(), length) };
            match rustyrbd::decode_admin_notify(bytes) {
                Ok(rustyrbd::AdminNotify::Quiesce { id }) => state.quiesce(id, notify_id, cookie),
                Ok(rustyrbd::AdminNotify::Unquiesce { id }) => {
                    if let Some(updates) = state
                        .updates
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .clone()
                    {
                        updates.unquiesce(id);
                    }
                    state.send_ack(PendingAck {
                        notify_id,
                        cookie,
                        response: None,
                    });
                }
                Err(error) => diag!("WARNING malformed RBD quiesce notification: {error}"),
                _ => unreachable!("quiesce opcode was decoded above"),
            }
        }
        Ok(notification) => {
            let response = match notification {
                rustyrbd::HeaderNotify::Acquired(client) => {
                    state.managed.acquired_hint(client);
                    None
                }
                rustyrbd::HeaderNotify::Released(client) => {
                    state.managed.released_hint(client);
                    None
                }
                rustyrbd::HeaderNotify::Request { client, .. } => {
                    state.managed.request(client, state.current_client())
                }
                _ => None,
            };
            state.send_ack(PendingAck {
                notify_id,
                cookie,
                response,
            });
        }
        Err(error) => diag!("WARNING malformed RBD header notification: {error}"),
    }
}

unsafe extern "C-unwind" fn watch_error(arg: *mut c_void, cookie: u64, error: i32) {
    let Some(state) = state_for(arg) else {
        return;
    };
    if state.gate.load(Ordering::Acquire) & CLOSING != 0 {
        return;
    }
    let panicked = contain_callback_panic("header_watch_error", || {
        state.record_loss(
            if error == 0 { -libc::ENOTCONN } else { error },
            "watch_error",
            Some(cookie),
        );
        state.request_recovery();
    });
    if panicked {
        state.record_loss(-libc::EIO, "callback_panic", Some(cookie));
        state.request_recovery();
    }
}

/// A locally cancelled recovery action, distinct from provider errno108.
#[derive(Debug)]
pub(crate) struct RecoveryCancelled;

/// One owned RADOS header watch with callback memory independent of the image.
/// A notification increments the generation before its ACK is submitted.
/// The caller must refresh metadata after a generation change and must not
/// admit writes after a watch error or a failed `check`.
pub struct HeaderWatch {
    io: *mut c_void,
    cluster: *mut c_void,
    pool: i64,
    namespace: Vec<u8>,
    cookie: u64,
    prior_unwatch: Vec<(u64, i32)>,
    instance: Option<unsafe extern "C" fn(*mut c_void) -> u64>,
    announcements: Option<Arc<super::announcements::Announcements>>,
    token: usize,
    state: Arc<WatchState>,
    fns: WatchFns,
    destroy: super::Destroy,
    active: bool,
    retiring: bool,
    header_gone: bool,
}

// SAFETY: the watch exclusively owns a private ioctx. librados permits its
// operations on the cleanup thread, while callback memory is Arc-owned and
// remains registered until the provider flush proves the callback drain.
unsafe impl Send for HeaderWatch {}
/// One image observation paired with its header registration epoch.
/// Initial-open observations precede registration and require a fresh watched
/// observation before DATA admission; ordinary observations also require
/// generation validation at the caller's admission boundary.
#[derive(Debug)]
pub struct WatchedHeadObservation {
    pub observed: ImageHeadObservation,
    generation: u64,
}

/// Ownership cancellation is control flow, distinct from application/provider
/// errno values. Public administrative entry points restart only this variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WritePermitError {
    Status(i32),
    OwnershipRestart,
}

/// A cloneable gate onto one header watch's recorded DATA admission state
/// (loss, generation, closing) and its ACK gate. It stays valid while the
/// image owns the watch; an admission always re-reads the live state.
pub(crate) struct WatchReadGate {
    active: bool,
    state: Arc<WatchState>,
    token: usize,
}

impl WatchReadGate {
    /// Admit one DATA read or write like [`HeaderWatch::admit_io`].
    pub(crate) fn admit_io(&self, generation: u64) -> Result<WritePermit, WatchedHeadError> {
        if !self.active {
            return Err(WatchedHeadError::Watch(-libc::ESHUTDOWN));
        }
        let recorded = || match self.loss() {
            0 if self.generation() == generation => Ok(()),
            0 => Err(WatchedHeadError::Stale),
            lost => Err(WatchedHeadError::Watch(lost)),
        };
        recorded()?;
        self.state
            .gate
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                if current & CLOSING != 0 || current & WRITE_COUNT == WRITE_COUNT {
                    None
                } else {
                    Some(current + 1)
                }
            })
            .map_err(|current| {
                WatchedHeadError::Watch(if current & CLOSING != 0 {
                    -libc::ESHUTDOWN
                } else {
                    -libc::EOVERFLOW
                })
            })?;
        let permit = WritePermit {
            owner_epoch: self.state.managed.epoch(),
            state: Arc::clone(&self.state),
            token: self.token,
        };
        // The permit now defers ACKs: a notification or loss recorded before
        // the increment is visible here, a later one waits for this I/O.
        recorded()?;
        if self.state.gate.load(Ordering::Acquire) & CLOSING != 0 {
            return Err(WatchedHeadError::Watch(-libc::ESHUTDOWN));
        }
        Ok(permit)
    }

    /// The watch generation this gate currently reports (peer notifications
    /// and watch replacement advance it without the writer mutex).
    pub(crate) fn generation(&self) -> u64 {
        self.state.generation.load(Ordering::Acquire)
    }

    fn loss(&self) -> i32 {
        self.state.loss_status.load(Ordering::Acquire)
    }
}

/// One admitted write. Its drop releases the write and sends any notification
/// ACKs waiting for already admitted writes to finish.
pub struct WritePermit {
    owner_epoch: u64,
    state: Arc<WatchState>,
    token: usize,
}

impl WritePermit {
    pub(crate) fn check_generation(&self, expected: u64) -> Result<(), WritePermitError> {
        if self.state.gate.load(Ordering::Acquire) & CLOSING != 0 {
            return Err(WritePermitError::Status(-libc::ESHUTDOWN));
        }
        let loss = self.state.loss_status.load(Ordering::Acquire);
        if loss != 0 {
            return Err(WritePermitError::Status(loss));
        }
        if self.state.managed.epoch() != self.owner_epoch {
            return Err(WritePermitError::OwnershipRestart);
        }
        if self.state.generation.load(Ordering::Acquire) != expected {
            return Err(WritePermitError::Status(-libc::EAGAIN));
        }
        self.state.managed.scan_status()
    }

    pub(crate) fn registration_token(&self) -> usize {
        self.token
    }

    pub(crate) fn generation_changed(&self, expected: u64) -> bool {
        self.state.generation.load(Ordering::Acquire) != expected
    }
}

impl std::fmt::Debug for WritePermit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WritePermit").finish_non_exhaustive()
    }
}

impl Drop for WritePermit {
    fn drop(&mut self) {
        self.state.release_write();
    }
}

impl WatchedHeadObservation {
    /// Retain pre-registration metadata for open. This does not validate watch
    /// health or grant DATA authority: the owner must force its first refresh.
    pub(crate) fn initial(observed: ImageHeadObservation, watch: &HeaderWatch) -> Self {
        Self {
            observed,
            generation: watch.generation(),
        }
    }

    /// Notification generation observed around the metadata query.
    pub fn generation(&self) -> u64 {
        self.generation
    }
}

/// Why a watched metadata observation or its later validation was rejected.
#[derive(Debug)]
pub enum WatchedHeadError {
    MismatchedContext,
    Watch(i32),
    Observe(ImageHeadObserveError),
    /// A format-1 refresh (legacy head source) failed.
    Legacy(super::image_head::LegacyObserveError),
    Stale,
}

impl std::fmt::Display for WatchedHeadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MismatchedContext => f.write_str("header watch and metadata context differ"),
            Self::Watch(status) => write!(f, "header watch lost ({status})"),
            Self::Observe(error) => std::fmt::Display::fmt(error, f),
            Self::Legacy(error) => std::fmt::Display::fmt(error, f),
            Self::Stale => f.write_str("header notification invalidated metadata observation"),
        }
    }
}

impl std::error::Error for WatchedHeadError {}

impl std::fmt::Debug for HeaderWatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeaderWatch")
            .field("generation", &self.generation())
            .field("loss_status", &self.loss_status())
            .field("active", &self.active)
            .finish_non_exhaustive()
    }
}

impl HeaderWatch {
    /// Deliver the same error callback as a failed provider watch in a
    /// diagnostics-only build, without changing the provider registration.
    #[cfg(feature = "lab-diagnostics")]
    pub(crate) fn inject_lab_transport_loss(&self) {
        unsafe { watch_error(self.token as *mut c_void, self.cookie, -libc::ENOTCONN) };
    }

    pub(crate) fn managed_owner(&self) -> Arc<ManagedOwner> {
        Arc::clone(&self.state.managed)
    }
    pub(crate) fn attach_recovery(&self, recovery: Arc<dyn Fn() + Send + Sync>) {
        *self
            .state
            .recovery
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(Arc::clone(&recovery));
        if self.state.transport_lost.load(Ordering::Acquire) {
            recovery();
        }
    }

    /// Replace only the provider registration; ownership must be restored
    /// separately before new writer admission. The stable callback state and
    /// notification ACK cookies survive this transport action.
    pub(crate) fn rewatch(&mut self, closing: &dyn Fn() -> bool) -> Result<i32, RecoveryCancelled> {
        if !self.active {
            return Err(RecoveryCancelled);
        }
        self.state.managed.reacquiring();
        self.state.transport_lost.store(false, Ordering::Release);
        let old = std::mem::take(&mut self.cookie);
        self.state.current_cookie.store(0, Ordering::Release);
        let unwatch = if old == 0 {
            0
        } else {
            unsafe { (self.fns.unwatch)(self.io, old) }
        };
        if unwatch < 0 && unwatch != -libc::ENOTCONN {
            self.prior_unwatch.push((old, unwatch));
            diag!("WARNING RBD writer rewatch unwatch failed (cookie={old}, status={unwatch})");
        }
        // Ceph's blocklist status is108, independent of host ESHUTDOWN.
        if unwatch == -super::CEPH_EBLOCKLISTED {
            self.state.managed.observe_watch_error(unwatch);
            self.state.loss_status.store(unwatch, Ordering::Release);
            return Ok(unwatch);
        }
        if closing() {
            return Err(RecoveryCancelled);
        }
        self.state.loss_status.store(0, Ordering::Release);
        let mut cookie = 0;
        let status = if crate::writer_recovery::consume_lab_rewatch_registration_failure() {
            -libc::EIO
        } else {
            unsafe {
                (self.fns.watch)(
                    self.io,
                    self.state.object.as_ptr(),
                    &mut cookie,
                    Some(notified),
                    Some(watch_error),
                    0,
                    self.token as *mut c_void,
                )
            }
        };
        if status != 0 {
            self.state.managed.observe_watch_error(status);
            self.state.loss_status.store(status, Ordering::Release);
            return Ok(status);
        }
        if cookie == 0 {
            self.state.loss_status.store(-libc::EIO, Ordering::Release);
            return Ok(-libc::EIO);
        }
        #[cfg(feature = "lab-diagnostics")]
        crate::writer_recovery::lab_rewatch_registered();
        self.cookie = cookie;
        self.state.current_cookie.store(cookie, Ordering::Release);
        if let Some(requests) = self
            .state
            .admin_requests
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            && rewatch_admin_requests(requests, self.state.current_client()).is_err()
        {
            return Ok(-libc::ESHUTDOWN);
        }
        if self
            .state
            .generation
            .try_update(Ordering::AcqRel, Ordering::Acquire, |generation| {
                generation.checked_add(1)
            })
            .is_err()
        {
            self.state
                .loss_status
                .store(-libc::EOVERFLOW, Ordering::Release);
            return Ok(-libc::EOVERFLOW);
        }
        Ok(self.check())
    }

    pub(crate) fn publish_recovery_update(&self) {
        let updates = self
            .state
            .updates
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(updates) = updates
            && let Err(status) = updates.queue_update(None)
        {
            diag!("WARNING RBD writer rewatch local update failed ({status})");
        }
    }

    pub(crate) fn flush_announcements(&self) -> i32 {
        self.announcements.as_ref().map_or(0, |queue| queue.flush())
    }

    pub(crate) fn attach_updates(&self, updates: Arc<ImageUpdates>) {
        *self.state.updates.lock().unwrap_or_else(|p| p.into_inner()) = Some(updates);
    }

    pub(crate) fn attach_admin(&self, service: &Arc<super::AdminService>) {
        *self.state.admin.lock().unwrap_or_else(|p| p.into_inner()) = Some(Arc::downgrade(service));
    }

    pub(crate) fn admin_requests(&self) -> Result<Arc<rustyrbd::AdminRequests>, i32> {
        self.state
            .admin_requests
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
            .ok_or(-libc::EINVAL)
    }

    pub(crate) fn close_admin_requests(&self) {
        if let Some(requests) = self
            .state
            .admin_requests
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
        {
            requests.close();
        }
    }

    pub(crate) fn registered_check(&self) -> Arc<dyn Fn() -> bool + Send + Sync> {
        let state = Arc::downgrade(&self.state);
        Arc::new(move || {
            state.upgrade().is_some_and(|state| {
                state.gate.load(Ordering::Acquire) & CLOSING == 0
                    && state.current_cookie.load(Ordering::Acquire) != 0
            })
        })
    }

    pub(crate) fn matches_context(&self, contexts: &RadosContextPair) -> bool {
        let cluster = unsafe { (contexts.owner.fns.get_cluster)(contexts.owner.metadata) };
        cluster == self.cluster
            && contexts.owner.pool == self.pool
            && contexts.owner.namespace == self.namespace
    }

    pub(crate) fn registration_token(&self) -> usize {
        self.token
    }

    pub(super) fn announcements(&self) -> Option<Arc<super::announcements::Announcements>> {
        self.announcements.as_ref().map(Arc::clone)
    }

    pub(crate) fn owner_failure(&self) -> Option<i32> {
        self.state.managed.retained_failure()
    }

    pub(crate) fn is_retiring(&self) -> bool {
        self.retiring
    }

    /// Record proof that the exact watched header was removed or observed
    /// absent by its guarded delete operation. Retirement intent alone does
    /// not make a later unwatch ENOENT successful.
    pub(crate) fn mark_header_gone(&mut self) -> Result<(), i32> {
        if !self.retiring {
            return Err(-libc::EINVAL);
        }
        self.header_gone = true;
        Ok(())
    }

    pub(crate) fn client_id(&self) -> rustyrbd::LockClientId {
        rustyrbd::LockClientId {
            instance: self
                .instance
                .map_or(0, |instance| unsafe { instance(self.cluster) }),
            watch_cookie: self.cookie,
        }
    }

    /// Cookie returned by the registered header watch for Ceph's internal
    /// exclusive-lock identity.
    pub fn cookie(&self) -> u64 {
        self.cookie
    }

    /// Admit one write against a versioned head generation and keep the watch
    /// notification ACK behind its completion. Lock and copy-up policy remain
    /// separate prerequisites for a user-visible image write.
    pub fn admit_write(&self, generation: u64) -> Result<WritePermit, WatchedHeadError> {
        self.validate_generation(generation)?;
        let permit = self.admit_io(generation)?;
        self.validate_generation(generation)?;
        Ok(permit)
    }

    /// Admit one DATA read or write like [`Self::admit_write`], from recorded
    /// state only: generation, closing and the loss the provider's watch error
    /// callback records. The data hot path makes no provider `watch_check`
    /// call (with this crate's librados a round trip to its messenger worker;
    /// the reference library does not check watch health per I/O either).
    /// Control paths keep the provider check through `admit_write`.
    pub(crate) fn admit_io(&self, generation: u64) -> Result<WritePermit, WatchedHeadError> {
        self.read_gate().admit_io(generation)
    }

    /// A cloneable gate onto this watch's recorded state, published by a
    /// writable image's read admission so an asynchronous read can admit
    /// itself (generation and loss) without the writer mutex.
    pub(crate) fn read_gate(&self) -> WatchReadGate {
        WatchReadGate {
            active: self.active,
            state: Arc::clone(&self.state),
            token: self.token,
        }
    }

    /// A healthy test watch for the WP-5 unit tests: no loss, generation 0,
    /// a fixed token and no-op provider callbacks. It admits writes against
    /// generation 0 without a live registration. `contexts` must be the fake
    /// pair the watch observes (`matches_context` compares the cluster, pool
    /// and namespace identity), `object` is the watched header object and
    /// `head_source` is the watch's head source (`Legacy` for a format-1
    /// head).
    #[cfg(test)]
    pub fn for_test_healthy(
        contexts: &RadosContextPair,
        object: &str,
        head_source: HeadSource,
        token: usize,
    ) -> Self {
        let cluster = unsafe { (contexts.owner.fns.get_cluster)(contexts.owner.metadata) };
        let state = Arc::new(WatchState {
            protocol: WatchProtocol::ImageHeader,
            io: 0,
            object: CString::new(object).expect("test object name"),
            head_source: Some(head_source),
            ack: test_ack,
            generation: AtomicU64::new(0),
            loss_status: AtomicI32::new(0),
            transport_lost: AtomicBool::new(false),
            managed: Arc::new(ManagedOwner::default()),
            identity: OnceLock::new(),
            current_cookie: AtomicU64::new(23),
            recovery: Mutex::new(None),
            gate: AtomicUsize::new(0),
            pending_acks: Mutex::new(Vec::new()),
            updates: Mutex::new(None),
            admin: Mutex::new(None),
            admin_requests: Mutex::new(None),
            pending_callbacks: AtomicUsize::new(0),
            close_wait: Mutex::new(()),
            close_ready: Condvar::new(),
        });
        Self {
            io: ptr::null_mut(),
            cluster,
            pool: contexts.owner.pool,
            namespace: contexts.owner.namespace.clone(),
            cookie: 23,
            prior_unwatch: Vec::new(),
            instance: None,
            announcements: None,
            token,
            state,
            fns: WatchFns {
                watch: test_watch,
                unwatch: test_unwatch,
                flush: test_flush,
                check: test_check,
                ack: test_ack,
            },
            destroy: test_destroy,
            active: true,
            retiring: false,
            header_gone: false,
        }
    }

    /// Query this watched image's current head and reject notifications that
    /// race the query. The caller must validate again before admitting I/O.
    pub fn observe_head(
        &self,
        contexts: &mut RadosContextPair,
    ) -> Result<WatchedHeadObservation, WatchedHeadError> {
        self.observe_head_mode(contexts, true)
    }

    /// Observe ordinary writable lifecycle compatibility, even when the
    /// resulting metadata context derives NON_PRIMARY read-only state.
    pub(crate) fn observe_writable_head(
        &self,
        contexts: &mut RadosContextPair,
    ) -> Result<WatchedHeadObservation, WatchedHeadError> {
        self.observe_head_mode(contexts, false)
    }

    fn observe_head_mode(
        &self,
        contexts: &mut RadosContextPair,
        read_only: bool,
    ) -> Result<WatchedHeadObservation, WatchedHeadError> {
        if !self.matches_context(contexts) {
            return Err(WatchedHeadError::MismatchedContext);
        }
        let status = self.check();
        if status < 0 {
            return Err(WatchedHeadError::Watch(status));
        }
        let generation = self.generation();
        let observed = match self.state.head_source {
            Some(HeadSource::V2) => {
                let image_id = self
                    .state
                    .object
                    .to_bytes()
                    .strip_prefix(b"rbd_header.")
                    .ok_or(WatchedHeadError::MismatchedContext)?;
                if read_only {
                    contexts
                        .observe_read_only_head_by_id_allocated(image_id.to_vec())
                        .map_err(WatchedHeadError::Observe)?
                } else {
                    contexts
                        .observe_writable_head_by_id_allocated(image_id.to_vec())
                        .map_err(WatchedHeadError::Observe)?
                }
            }
            // The legacy source re-runs the v1 refresh (header + `snap_list`)
            // by image name; the read-only flag is irrelevant to it.
            Some(HeadSource::Legacy) => {
                let name = self
                    .state
                    .object
                    .to_bytes()
                    .strip_suffix(b".rbd")
                    .ok_or(WatchedHeadError::MismatchedContext)?;
                let legacy = contexts
                    .observe_legacy_head(name)
                    .map_err(WatchedHeadError::Legacy)?;
                ImageHeadObservation {
                    image_id: name.to_vec(),
                    head: legacy.head,
                }
            }
            None => return Err(WatchedHeadError::MismatchedContext),
        };
        self.validate_generation(generation)?;
        Ok(WatchedHeadObservation {
            observed,
            generation,
        })
    }

    /// Check that the watch remains healthy and no notification has arrived
    /// since the supplied observation. This alone is not a writer grant.
    pub fn validate_generation(&self, generation: u64) -> Result<(), WatchedHeadError> {
        if self.generation() != generation {
            return Err(WatchedHeadError::Stale);
        }
        let status = self.check();
        if status < 0 {
            return Err(WatchedHeadError::Watch(status));
        }
        if self.generation() != generation {
            return Err(WatchedHeadError::Stale);
        }
        Ok(())
    }

    /// Invalidation epoch for header notifications and lost/replaced watches.
    pub fn generation(&self) -> u64 {
        self.state.generation.load(Ordering::Acquire)
    }

    /// Deliver one test header notification: the next refresh observes the
    /// current provider state under a new generation, exactly as a peer's
    /// committed header change does.
    #[cfg(test)]
    pub(crate) fn for_test_deliver_notification(&self) {
        self.state.generation.fetch_add(1, Ordering::AcqRel);
    }

    /// The head source decided at registration, `None` for metadata watches.
    pub(crate) fn head_source(&self) -> Option<HeadSource> {
        self.state.head_source
    }

    /// The watched header object: `rbd_header.<id>` for a format-2 head,
    /// `<name>.rbd` for a format-1 head. Header-targeted notifications
    /// (quiesce requests, header updates) address this object.
    pub(crate) fn header_object(&self) -> &std::ffi::CStr {
        self.state.object.as_c_str()
    }

    /// The first observed watch or local admission failure, or zero while healthy.
    pub fn loss_status(&self) -> i32 {
        self.state.loss_status.load(Ordering::Acquire)
    }

    /// Check provider watch health before a writer relies on its generation.
    /// Nonnegative values are healthy ages; negative values are stored errors,
    /// not proof that a deadline elapsed during this call.
    pub fn check(&self) -> i32 {
        if !self.active {
            return -libc::ESHUTDOWN;
        }
        let lost = self.loss_status();
        if lost != 0 {
            return lost;
        }
        let status = unsafe { (self.fns.check)(self.io, self.cookie) };
        if status < 0 {
            self.state
                .record_loss(status, "watch_check", Some(self.cookie));
            self.state.request_recovery();
        }
        status
    }

    fn finish(&mut self) -> i32 {
        let announcements = self.announcements.take().map_or(0, |queue| queue.close());
        let watch = self.retire_provider_watch();
        if watch != 0 { watch } else { announcements }
    }

    /// Confirm unregistration and drain provider callbacks before releasing
    /// the private ioctx. Failed proof leaves the callback registry, callback
    /// state and raw ioctx reachable; it does not retry unwatch. Symbols are
    /// resolved from the consumer's RTLD_DEFAULT instance, so the caller must
    /// keep that librados instance and this callback code loaded after an
    /// uncertain close.
    fn retire_provider_watch(&mut self) -> i32 {
        if !self.active {
            return 0;
        }
        self.state.begin_close();
        let unwatch = if self.cookie == 0 {
            0
        } else {
            unsafe { (self.fns.unwatch)(self.io, self.cookie) }
        };
        let status = effective_retirement_unwatch(unwatch, self.header_gone);
        let prior_locally_absent = !self.prior_unwatch.is_empty()
            && self.prior_unwatch.iter().all(|(cookie, error)| {
                *error == -super::CEPH_EBLOCKLISTED
                    && unsafe { (self.fns.check)(self.io, *cookie) } == -libc::ENOTCONN
            });
        let flush = unsafe { (self.fns.flush)(self.cluster) };
        let prior_status = self.prior_unwatch.first().map_or(0, |(_, error)| *error);
        let locally_drained = self.prior_unwatch.is_empty() || prior_locally_absent;
        if status == 0 && locally_drained && flush == 0 {
            lock_registry().remove(&self.token);
            unsafe { (self.destroy)(self.io) };
            self.active = false;
            if prior_locally_absent {
                diag!(
                    "WARNING RBD header watch remote unwatch was blocklisted ({}); local cookie absence and callback drain proven, server watcher removal unconfirmed",
                    prior_status
                );
                return prior_status;
            }
            return 0;
        }
        let status = if status != 0 {
            status
        } else if prior_status != 0 {
            prior_status
        } else {
            flush
        };
        diag!(
            "WARNING RBD header watch cleanup proof failed (unwatch={unwatch}, prior_cookie_absent={prior_locally_absent}, flush={flush}, prior_unwatch={:?}); retaining callback state and ioctx",
            self.prior_unwatch,
        );
        status
    }

    /// Unwatch, drain accepted callbacks, then release the private ioctx.
    pub fn close(mut self) -> i32 {
        if self.is_dispatching_callback() {
            // The callback may be waiting for its final ACK or permit release.
            // Seal synchronously, then let another thread perform the real
            // unwatch/flush drain after this callback returns.
            self.state.seal_close();
            let deferred = std::sync::Arc::new(std::sync::Mutex::new(Some(self)));
            let worker = std::sync::Arc::clone(&deferred);
            match std::thread::Builder::new()
                .name("rustyrbd-header-watch-close".into())
                .spawn(move || {
                    let Some(mut watch) = worker.lock().unwrap_or_else(|p| p.into_inner()).take()
                    else {
                        return;
                    };
                    let status = watch.finish();
                    if status != 0 {
                        watch.active = false;
                        diag!("WARNING RBD deferred header watch cleanup failed ({status})");
                    }
                }) {
                Ok(_) => return -libc::EDEADLK,
                Err(error) => {
                    // Keep provider state reachable if no cleanup thread can
                    // be created. Dropping it here would run the same flush
                    // on the callback thread and can deadlock or free memory
                    // still visible to librados.
                    if let Some(watch) = deferred.lock().unwrap_or_else(|p| p.into_inner()).take() {
                        std::mem::forget(watch);
                    }
                    diag!(
                        "WARNING RBD header watch cleanup thread creation failed ({error}); retaining ioctx"
                    );
                    return -libc::EAGAIN;
                }
            }
        }
        let status = self.finish();
        if status != 0 {
            // Avoid a second implicit Drop attempt. The registry retains the
            // callback state/ioctx on any incomplete provider proof.
            self.active = false;
        }
        status
    }

    /// Stop callback admission before removing the watched header while its
    /// class owner is still retained through resource retirement. This marks
    /// retirement intent only; unwatch ENOENT remains an error until the caller
    /// separately proves that the exact header object is gone.
    pub(crate) fn begin_retirement(&mut self) -> i32 {
        self.state.seal_close();
        self.retiring = true;
        if self.is_dispatching_callback() {
            return -libc::EDEADLK;
        }
        self.state.wait_closed_callbacks();
        let announcement_status = self.flush_announcements();
        if announcement_status != 0 {
            return announcement_status;
        }
        if let Some((_, status)) = self.prior_unwatch.first() {
            return *status;
        }
        0
    }

    fn is_dispatching_callback(&self) -> bool {
        ImageUpdates::dispatching_callback_on_this_thread()
    }
}

impl Drop for HeaderWatch {
    fn drop(&mut self) {
        let status = self.finish();
        if status != 0 {
            diag!("WARNING RBD header watch cleanup failed ({status})");
        }
    }
}

impl RadosContextPair {
    /// Register an independent metadata watch for one validated image ID.
    /// Registration succeeds before this method returns; the resulting owner
    /// keeps its own ioctx and provider library until close.
    pub fn watch_header(&self, image_id: &[u8]) -> Result<HeaderWatch, ContextError> {
        if image_id.is_empty() {
            return Err(ContextError::InvalidInput);
        }
        let mut object = b"rbd_header.".to_vec();
        object.extend_from_slice(image_id);
        let object = CString::new(object).map_err(|_| ContextError::InvalidInput)?;
        self.finish_image_header_watch(&object, HeadSource::V2)
    }

    /// Register the format-1 writable watch on `<name>.rbd` before the handle
    /// is published. The head source is the legacy name-based observation
    /// (doc/spec/rustyrbd/ffi-format1-image.md "Writable open").
    pub fn watch_legacy_header(&self, image_name: &[u8]) -> Result<HeaderWatch, ContextError> {
        if image_name.is_empty() || image_name.contains(&0) {
            return Err(ContextError::InvalidInput);
        }
        let mut object = image_name.to_vec();
        object.extend_from_slice(b".rbd");
        let object = CString::new(object).map_err(|_| ContextError::InvalidInput)?;
        self.finish_image_header_watch(&object, HeadSource::Legacy)
    }

    fn finish_image_header_watch(
        &self,
        object: &std::ffi::CStr,
        source: HeadSource,
    ) -> Result<HeaderWatch, ContextError> {
        let mut watch = self.watch_object(object, WatchProtocol::ImageHeader, Some(source))?;
        let instance: unsafe extern "C" fn(*mut c_void) -> u64 =
            unsafe { self.symbols.get(b"rados_get_instance_id\0")? };
        watch.instance = Some(instance);
        let _ = watch.state.identity.set(ClientIdentity {
            cluster: watch.cluster as usize,
            instance,
        });
        *watch
            .state
            .admin_requests
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(Arc::new(rustyrbd::AdminRequests::new(
            watch.state.current_client(),
        )));
        watch.announcements = Some(super::announcements::Announcements::new_with_object(
            self,
            watch.state.object.to_bytes(),
        )?);
        Ok(watch)
    }

    /// Watch a named metadata object, acknowledging notifications until close.
    pub(crate) fn watch_metadata_object(
        &self,
        object: &std::ffi::CStr,
    ) -> Result<HeaderWatch, ContextError> {
        self.watch_object(object, WatchProtocol::Metadata, None)
    }

    fn watch_object(
        &self,
        object: &std::ffi::CStr,
        protocol: WatchProtocol,
        head_source: Option<HeadSource>,
    ) -> Result<HeaderWatch, ContextError> {
        let object = object.to_owned();
        let fns = unsafe { WatchFns::load(&self.symbols) }?;
        let cluster = unsafe { (self.owner.fns.get_cluster)(self.owner.metadata) };
        if cluster.is_null() {
            return Err(ContextError::InvalidInput);
        }
        let namespace = CString::new(self.owner.namespace.as_slice())
            .map_err(|_| ContextError::InvalidNamespace)?;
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
        let set_namespace: SetNamespace = self.owner.fns.set_namespace;
        unsafe { set_namespace(io, namespace.as_ptr()) };
        let token = match NEXT_TOKEN.try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
            current.checked_add(1)
        }) {
            Ok(token) => token,
            Err(_) => {
                unsafe { (self.owner.fns.destroy)(io) };
                return Err(ContextError::InvalidInput);
            }
        };
        let state = Arc::new(WatchState {
            protocol,
            io: io as usize,
            object,
            head_source,
            ack: fns.ack,
            generation: AtomicU64::new(0),
            loss_status: AtomicI32::new(0),
            transport_lost: AtomicBool::new(false),
            managed: Arc::new(ManagedOwner::default()),
            identity: OnceLock::new(),
            current_cookie: AtomicU64::new(0),
            recovery: Mutex::new(None),
            gate: AtomicUsize::new(0),
            pending_acks: Mutex::new(Vec::new()),
            admin: Mutex::new(None),
            admin_requests: Mutex::new(None),
            updates: Mutex::new(None),
            pending_callbacks: AtomicUsize::new(0),
            close_wait: Mutex::new(()),
            close_ready: Condvar::new(),
        });
        lock_registry().insert(token, Arc::clone(&state));
        let mut cookie = 0;
        let status = unsafe {
            (fns.watch)(
                io,
                state.object.as_ptr(),
                &mut cookie,
                Some(notified),
                Some(watch_error),
                0,
                token as *mut c_void,
            )
        };
        if status != 0 {
            let flush = unsafe { (fns.flush)(cluster) };
            lock_registry().remove(&token);
            if flush == 0 {
                unsafe { (self.owner.fns.destroy)(io) };
            } else {
                diag!(
                    "WARNING RBD failed header watch callback drain failed ({flush}); retaining ioctx"
                );
            }
            return Err(ContextError::Remote(status));
        }
        state.current_cookie.store(cookie, Ordering::Release);
        Ok(HeaderWatch {
            io,
            cluster,
            pool: self.owner.pool,
            namespace: self.owner.namespace.clone(),
            cookie,
            prior_unwatch: Vec::new(),
            instance: None,
            announcements: None,
            token,
            state,
            fns,
            destroy: self.owner.fns.destroy,
            active: true,
            retiring: false,
            header_gone: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use deadline::testkit::recv;

    const WAIT: std::time::Duration = std::time::Duration::from_secs(5);

    #[test]
    fn closed_admin_requests_do_not_prevent_data_watch_recovery() {
        let requests = rustyrbd::AdminRequests::new(rustyrbd::LockClientId::default());
        assert_eq!(
            rewatch_admin_requests(&requests, rustyrbd::LockClientId::default()),
            Ok(())
        );
        requests.close();
        assert_eq!(
            rewatch_admin_requests(&requests, rustyrbd::LockClientId::default()),
            Ok(())
        );
        assert_eq!(
            requests.rewatch(rustyrbd::LockClientId::default()),
            Err(rustyrbd::AdminRequestError::Closed)
        );
    }

    #[test]
    fn retirement_intent_requires_proven_header_absence_before_enoent_normalization() {
        let _guard = TEST_LOCK.lock().unwrap();
        CLOSE_ORDER.store(0, Ordering::SeqCst);
        assert_eq!(effective_retirement_unwatch(0, false), 0);
        assert_eq!(
            effective_retirement_unwatch(-libc::ENOENT, false),
            -libc::ENOENT
        );
        assert_eq!(effective_retirement_unwatch(-libc::ENOENT, true), 0);
        assert_eq!(effective_retirement_unwatch(-libc::EIO, true), -libc::EIO);
        assert_eq!(
            effective_retirement_unwatch(-libc::ENOTCONN, true),
            -libc::ENOTCONN
        );
        assert_eq!(
            effective_retirement_unwatch(-libc::ESHUTDOWN, true),
            -libc::ESHUTDOWN
        );

        let updates = ImageUpdates::new(0).unwrap();
        let state = shared_test_state(updates);
        state.gate.store(0, Ordering::Release);
        let io = Box::into_raw(Box::new(0u8)).cast();
        let mut watch = HeaderWatch {
            io,
            cluster: 7usize as *mut c_void,
            pool: 1,
            namespace: Vec::new(),
            cookie: 23,
            prior_unwatch: Vec::new(),
            instance: None,
            announcements: None,
            token: 0,
            state,
            fns: WatchFns {
                watch: start,
                unwatch,
                flush,
                check,
                ack,
            },
            destroy,
            active: true,
            retiring: false,
            header_gone: false,
        };
        assert_eq!(watch.begin_retirement(), 0);
        // A failed or uncertain header delete leaves only retirement intent.
        assert_eq!(
            effective_retirement_unwatch(-libc::ENOENT, watch.header_gone),
            -libc::ENOENT
        );
        assert_eq!(watch.mark_header_gone(), Ok(()));
        assert_eq!(
            effective_retirement_unwatch(-libc::ENOENT, watch.header_gone),
            0
        );
        assert_eq!(watch.close(), 0);
    }

    static CHECKS: AtomicUsize = AtomicUsize::new(0);
    unsafe extern "C-unwind" fn counted_check(_io: *mut c_void, cookie: u64) -> i32 {
        assert_eq!(cookie, 23);
        CHECKS.fetch_add(1, Ordering::SeqCst);
        1
    }

    #[test]
    fn data_io_admission_uses_recorded_state_without_provider_checks() {
        let _guard = TEST_LOCK.lock().unwrap();
        CLOSE_ORDER.store(0, Ordering::SeqCst);
        CHECKS.store(0, Ordering::SeqCst);
        let updates = ImageUpdates::new(0).unwrap();
        let state = shared_test_state(Arc::clone(&updates));
        state.gate.store(0, Ordering::Release);
        let watch = HeaderWatch {
            io: Box::into_raw(Box::new(0u8)).cast(),
            cluster: 7usize as *mut c_void,
            pool: 1,
            namespace: Vec::new(),
            cookie: 23,
            prior_unwatch: Vec::new(),
            instance: None,
            announcements: None,
            token: 0,
            state: Arc::clone(&state),
            fns: WatchFns {
                watch: start,
                unwatch,
                flush,
                check: counted_check,
                ack,
            },
            destroy,
            active: true,
            retiring: false,
            header_gone: false,
        };
        // DATA admission: no provider round trip, but a held permit.
        let permit = watch.admit_io(0).unwrap();
        assert_eq!(CHECKS.load(Ordering::SeqCst), 0);
        assert_eq!(state.gate.load(Ordering::Acquire) & WRITE_COUNT, 1);
        drop(permit);
        assert_eq!(state.gate.load(Ordering::Acquire) & WRITE_COUNT, 0);
        // Control admission keeps both provider checks.
        drop(watch.admit_write(0).unwrap());
        assert_eq!(CHECKS.load(Ordering::SeqCst), 2);
        // A notification makes the observed generation stale.
        state.generation.store(1, Ordering::Release);
        assert!(matches!(watch.admit_io(0), Err(WatchedHeadError::Stale)));
        // A loss recorded by the watch error callback refuses DATA at once.
        state.loss_status.store(-libc::ENOTCONN, Ordering::Release);
        assert!(matches!(
            watch.admit_io(1),
            Err(WatchedHeadError::Watch(status)) if status == -libc::ENOTCONN
        ));
        assert_eq!(CHECKS.load(Ordering::SeqCst), 2);
        assert_eq!(state.gate.load(Ordering::Acquire) & WRITE_COUNT, 0);
        assert_eq!(watch.close(), 0);
        updates.close();
    }

    #[test]
    fn close_of_other_watch_from_update_callback_defers_cluster_drain() {
        let _guard = TEST_LOCK.lock().unwrap();
        CLOSE_ORDER.store(0, Ordering::SeqCst);
        *DEFERRED_CLOSE_DONE.0.lock().unwrap() = false;
        let io = Box::into_raw(Box::new(0u8)).cast();
        let callback_updates = ImageUpdates::new(0).unwrap();
        let watched_updates = ImageUpdates::new(0).unwrap();
        let mut state = shared_test_state(Arc::clone(&watched_updates));
        let state_mut = Arc::get_mut(&mut state).unwrap();
        state_mut.io = io as usize;
        state_mut.gate.store(0, Ordering::Release);
        state_mut.pending_callbacks.store(1, Ordering::Release);
        let token = NEXT_TOKEN
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                value.checked_add(1)
            })
            .unwrap();
        lock_registry().insert(token, Arc::clone(&state));
        let mut watch = HeaderWatch {
            io,
            cluster: 7usize as *mut c_void,
            pool: 1,
            namespace: Vec::new(),
            cookie: 23,
            prior_unwatch: Vec::new(),
            instance: None,
            announcements: None,
            token,
            state: Arc::clone(&state),
            fns: WatchFns {
                watch: start,
                unwatch,
                flush,
                check,
                ack,
            },
            destroy: destroy_deferred,
            active: true,
            retiring: false,
            header_gone: false,
        };

        callback_updates.with_callback_marker_for_test(|| {
            assert_eq!(watch.begin_retirement(), -libc::EDEADLK);
            assert_ne!(state.gate.load(Ordering::Acquire) & CLOSING, 0);
            assert_eq!(CLOSE_ORDER.load(Ordering::SeqCst), 0);
            assert_eq!(watch.close(), -libc::EDEADLK);
        });
        state.pending_callbacks.fetch_sub(1, Ordering::AcqRel);
        state.close_ready.notify_all();
        let guard = DEFERRED_CLOSE_DONE.0.lock().unwrap();
        let (guard, timeout) = DEFERRED_CLOSE_DONE
            .1
            .wait_timeout_while(guard, std::time::Duration::from_secs(5), |done| !*done)
            .unwrap();
        if timeout.timed_out() && !*guard {
            deadline::testkit::timeout(
                "deferred header watch close",
                std::time::Duration::from_secs(5),
                "callback return",
            );
        }
        assert_eq!(CLOSE_ORDER.load(Ordering::SeqCst), 3);
        assert!(state_for(token as *mut c_void).is_none());
        assert_eq!(callback_updates.close(), 0);
        assert_eq!(watched_updates.close(), 0);
    }

    struct UnexpectedProgress;
    impl super::super::admin_requests::ProgressTransport for UnexpectedProgress {
        fn send(&self, _: &[u8]) {
            panic!("snapshot test cannot send progress");
        }
        fn close(&self) -> i32 {
            0
        }
    }
    struct TestAdminExecutor {
        calls: Arc<AtomicUsize>,
        release: Arc<(Mutex<bool>, Condvar)>,
    }
    impl super::super::AdminExecutor for TestAdminExecutor {
        fn prepare(&self, _: &[u8]) -> Result<super::super::Execution, i32> {
            let calls = Arc::clone(&self.calls);
            let release = Arc::clone(&self.release);
            Ok(Box::new(move |_| {
                let guard = release.0.lock().unwrap();
                calls.fetch_add(1, Ordering::AcqRel);
                release.1.notify_all();
                let (guard, timeout) = release
                    .1
                    .wait_timeout_while(guard, std::time::Duration::from_secs(5), |released| {
                        !*released
                    })
                    .unwrap();
                if timeout.timed_out() && !*guard {
                    rustyrados::diag!(
                        "WARNING TIMEOUT RBD admin test execution exceeded 5s (release gate)"
                    );
                    return -libc::ETIMEDOUT;
                }
                -libc::ENOENT
            }))
        }
    }
    type AdminAcks = Mutex<Vec<(u64, Option<i32>)>>;
    unsafe extern "C-unwind" fn admin_ack(
        io: *mut c_void,
        _: *const c_char,
        notify: u64,
        _: u64,
        data: *const c_char,
        length: i32,
    ) -> i32 {
        let acks = unsafe { &*io.cast::<AdminAcks>() };
        let result = if length == 0 {
            None
        } else {
            assert_eq!(length, 10);
            let bytes = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), 10) };
            Some(i32::from_le_bytes(bytes[6..10].try_into().unwrap()))
        };
        acks.lock().unwrap().push((notify, result));
        0
    }
    fn admin_test_ack(state: &Arc<WatchState>, notify_id: u64) -> HeaderUpdateAck {
        state.pending_callbacks.fetch_add(1, Ordering::AcqRel);
        HeaderUpdateAck {
            state: Arc::clone(state),
            notification: Some(PendingAck {
                notify_id,
                cookie: 23,
                response: None,
            }),
        }
    }
    #[test]
    fn malformed_admin_request_is_answered_only_by_an_admitting_owner() {
        let updates = ImageUpdates::new(0).unwrap();
        let acks = Box::new(AdminAcks::default());
        let mut state = shared_test_state(Arc::clone(&updates));
        let mutable = Arc::get_mut(&mut state).unwrap();
        mutable.io = std::ptr::from_ref(acks.as_ref()) as usize;
        mutable.ack = admin_ack;
        let malformed = [0xffu8; 3];
        // A non-owner acknowledges empty without decoding the payload.
        state.admin_request(9, &malformed, 1, 23);
        // A zero-status block also answers empty.
        let owner = rustyrbd::LockClientId {
            instance: 42,
            watch_cookie: 99,
        };
        state.managed.acquired(owner);
        state.managed.ready(owner);
        let block = state.managed.block_requests(0).unwrap();
        state.admin_request(9, &malformed, 2, 23);
        drop(block);
        // Only the admitting owner reports the malformed request.
        state.admin_request(9, &malformed, 3, 23);
        assert_eq!(
            *acks.lock().unwrap(),
            [(1, None), (2, None), (3, Some(-libc::EINVAL))]
        );
        updates.close();
    }

    #[test]
    fn admin_acceptance_deduplicates_full_ids_and_bypasses_data_ack_gate() {
        let updates = ImageUpdates::new(0).unwrap();
        let acks = Box::new(AdminAcks::default());
        let mut state = shared_test_state(Arc::clone(&updates));
        let mutable = Arc::get_mut(&mut state).unwrap();
        mutable.io = std::ptr::from_ref(acks.as_ref()) as usize;
        mutable.ack = admin_ack;
        let calls = Arc::new(AtomicUsize::new(0));
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let completions = Arc::new(Mutex::new(Vec::new()));
        let output = Arc::clone(&completions);
        let service = super::super::AdminService::new(
            Arc::new(TestAdminExecutor {
                calls: Arc::clone(&calls),
                release: Arc::clone(&release),
            }),
            Box::new(move |payload| {
                if let rustyrbd::AdminNotify::Complete { id, result } =
                    rustyrbd::decode_admin_notify(payload).unwrap()
                {
                    output.lock().unwrap().push((id, result));
                } else {
                    panic!("expected completion");
                }
                0
            }),
            Arc::new(|| true),
            Arc::new(UnexpectedProgress),
        );
        let id = rustyrbd::AsyncRequestId {
            client: rustyrbd::LockClientId {
                instance: 7,
                watch_cookie: 23,
            },
            sequence: 11,
        };
        service.submit(9, id, b"first", admin_test_ack(&state, 1));
        // Different kind/payload with the SAME full identity cannot execute.
        service.submit(7, id, b"different", admin_test_ack(&state, 2));
        assert_eq!(*acks.lock().unwrap(), [(1, Some(0)), (2, Some(0))]);
        assert!(completions.lock().unwrap().is_empty());
        *release.0.lock().unwrap() = true;
        release.1.notify_all();
        service.wait_idle_for_test();
        assert_eq!(calls.load(Ordering::Acquire), 1);
        assert_eq!(*completions.lock().unwrap(), [(id, -libc::ENOENT)]);
        service.submit(9, id, b"cached", admin_test_ack(&state, 3));
        assert_eq!(acks.lock().unwrap().last(), Some(&(3, Some(-libc::ENOENT))));
        for (index, other) in [
            rustyrbd::AsyncRequestId {
                client: rustyrbd::LockClientId {
                    instance: 8,
                    ..id.client
                },
                ..id
            },
            rustyrbd::AsyncRequestId {
                client: rustyrbd::LockClientId {
                    watch_cookie: 24,
                    ..id.client
                },
                ..id
            },
        ]
        .into_iter()
        .enumerate()
        {
            service.submit(
                9,
                other,
                b"independent",
                admin_test_ack(&state, 4 + index as u64),
            );
        }
        service.wait_idle_for_test();
        assert_eq!(calls.load(Ordering::Acquire), 3);
        service.close();
        assert_eq!(state.pending_callbacks.load(Ordering::Acquire), 0);
        assert!(state.lock_pending().is_empty());
        updates.close();
    }

    #[test]
    fn legacy_admin_response_is_final_and_unregistered_watch_stops_completion() {
        let updates = ImageUpdates::new(0).unwrap();
        let acks = Box::new(AdminAcks::default());
        let mut state = shared_test_state(Arc::clone(&updates));
        let mutable = Arc::get_mut(&mut state).unwrap();
        mutable.io = std::ptr::from_ref(acks.as_ref()) as usize;
        mutable.ack = admin_ack;
        let calls = Arc::new(AtomicUsize::new(0));
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let sends = Arc::new(AtomicUsize::new(0));
        let sent = Arc::clone(&sends);
        let registered = Arc::new(AtomicBool::new(true));
        let check = Arc::clone(&registered);
        let service = super::super::AdminService::new(
            Arc::new(TestAdminExecutor {
                calls,
                release: Arc::clone(&release),
            }),
            Box::new(move |_| {
                if sent.fetch_add(1, Ordering::AcqRel) == 0 {
                    -libc::ETIMEDOUT
                } else {
                    0
                }
            }),
            Arc::new(move || check.load(Ordering::Acquire)),
            Arc::new(UnexpectedProgress),
        );
        service.submit(
            9,
            rustyrbd::AsyncRequestId::default(),
            b"legacy",
            admin_test_ack(&state, 1),
        );
        assert!(acks.lock().unwrap().is_empty());
        *release.0.lock().unwrap() = true;
        release.1.notify_all();
        service.wait_idle_for_test();
        assert_eq!(*acks.lock().unwrap(), [(1, Some(-libc::ENOENT))]);
        assert_eq!(sends.load(Ordering::Acquire), 0);
        let retried = rustyrbd::AsyncRequestId {
            sequence: 2,
            ..Default::default()
        };
        service.submit(9, retried, b"retry", admin_test_ack(&state, 4));
        service.wait_idle_for_test();
        assert_eq!(sends.load(Ordering::Acquire), 2);
        registered.store(false, Ordering::Release);
        let id = rustyrbd::AsyncRequestId {
            sequence: 1,
            ..Default::default()
        };
        service.submit(9, id, b"unregistered", admin_test_ack(&state, 2));
        service.wait_idle_for_test();
        assert_eq!(sends.load(Ordering::Acquire), 2);
        service.close();
        service.submit(9, id, b"closed", admin_test_ack(&state, 3));
        assert_eq!(
            acks.lock().unwrap().last(),
            Some(&(3, Some(-crate::ERESTART)))
        );
        assert_eq!(state.pending_callbacks.load(Ordering::Acquire), 0);
        updates.close();
    }

    #[test]
    fn admin_close_cancels_queued_execution_and_drains_accepted_work() {
        let updates = ImageUpdates::new(0).unwrap();
        let acks = Box::new(AdminAcks::default());
        let mut state = shared_test_state(Arc::clone(&updates));
        let mutable = Arc::get_mut(&mut state).unwrap();
        mutable.io = std::ptr::from_ref(acks.as_ref()) as usize;
        mutable.ack = admin_ack;
        let calls = Arc::new(AtomicUsize::new(0));
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let service = super::super::AdminService::new(
            Arc::new(TestAdminExecutor {
                calls: Arc::clone(&calls),
                release: Arc::clone(&release),
            }),
            Box::new(|_| panic!("sealed service cannot send completion")),
            Arc::new(|| true),
            Arc::new(UnexpectedProgress),
        );
        let id = rustyrbd::AsyncRequestId {
            sequence: 1,
            ..Default::default()
        };
        service.submit(9, id, b"executing", admin_test_ack(&state, 1));
        let guard = release.0.lock().unwrap();
        let (guard, timeout) = release
            .1
            .wait_timeout_while(guard, std::time::Duration::from_secs(5), |_| {
                calls.load(Ordering::Acquire) == 0
            })
            .unwrap();
        if timeout.timed_out() && calls.load(Ordering::Acquire) == 0 {
            rustyrados::diag!("WARNING TIMEOUT RBD admin test entry exceeded 5s (first job)");
            panic!("admin job not entered");
        }
        drop(guard);
        service.submit(
            9,
            rustyrbd::AsyncRequestId { sequence: 2, ..id },
            b"queued",
            admin_test_ack(&state, 2),
        );
        service.seal();
        *release.0.lock().unwrap() = true;
        release.1.notify_all();
        service.wait_idle_for_test();
        service.close();
        assert_eq!(calls.load(Ordering::Acquire), 1);
        assert_eq!(*acks.lock().unwrap(), [(1, Some(0)), (2, Some(0))]);
        assert_eq!(state.pending_callbacks.load(Ordering::Acquire), 0);
        updates.close();
    }

    static ACKS: AtomicUsize = AtomicUsize::new(0);
    static CLOSE_ORDER: AtomicUsize = AtomicUsize::new(0);
    static TEST_LOCK: Mutex<()> = Mutex::new(());
    static DEFERRED_CLOSE_DONE: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());

    unsafe extern "C-unwind" fn ack(
        _io: *mut c_void,
        oid: *const c_char,
        notify_id: u64,
        cookie: u64,
        _data: *const c_char,
        length: i32,
    ) -> i32 {
        assert_eq!(
            unsafe { std::ffi::CStr::from_ptr(oid) }.to_bytes(),
            b"rbd_header.image1"
        );
        assert_eq!((notify_id, cookie), (11, 23));
        if length == 10 {
            assert_eq!(
                unsafe { std::slice::from_raw_parts(_data.cast::<u8>(), 10) },
                rustyrbd::encode_notify_response(0).as_slice()
            );
        } else {
            assert_eq!(length, 0);
        }
        ACKS.fetch_add(1, Ordering::SeqCst);
        0
    }

    unsafe extern "C-unwind" fn start(
        _io: *mut c_void,
        _oid: *const c_char,
        _cookie: *mut u64,
        _notify: Notify,
        _error: WatchError,
        _seconds: u32,
        _arg: *mut c_void,
    ) -> i32 {
        0
    }

    unsafe extern "C-unwind" fn unwatch(_io: *mut c_void, cookie: u64) -> i32 {
        assert_eq!(cookie, 23);
        assert_eq!(CLOSE_ORDER.fetch_add(1, Ordering::SeqCst), 0);
        0
    }

    unsafe extern "C-unwind" fn failed_unwatch(_io: *mut c_void, cookie: u64) -> i32 {
        assert_eq!(cookie, 23);
        assert_eq!(CLOSE_ORDER.fetch_add(1, Ordering::SeqCst), 0);
        -libc::EIO
    }

    unsafe extern "C-unwind" fn check_absent_before_flush(_io: *mut c_void, cookie: u64) -> i32 {
        assert_eq!(cookie, 23);
        assert_eq!(CLOSE_ORDER.load(Ordering::SeqCst), 0);
        -libc::ENOTCONN
    }

    unsafe extern "C-unwind" fn check_still_present(_io: *mut c_void, cookie: u64) -> i32 {
        assert_eq!(cookie, 23);
        assert_eq!(CLOSE_ORDER.load(Ordering::SeqCst), 0);
        1
    }

    unsafe extern "C-unwind" fn one_of_two_cookies_present(_io: *mut c_void, cookie: u64) -> i32 {
        assert!(cookie == 23 || cookie == 24);
        assert_eq!(CLOSE_ORDER.load(Ordering::SeqCst), 0);
        if cookie == 23 { -libc::ENOTCONN } else { 1 }
    }

    unsafe extern "C-unwind" fn flush_without_current_watch(cluster: *mut c_void) -> i32 {
        assert_eq!(cluster as usize, 7);
        assert_eq!(CLOSE_ORDER.fetch_add(1, Ordering::SeqCst), 0);
        0
    }

    unsafe extern "C" fn destroy_without_current_watch(io: *mut c_void) {
        assert_eq!(CLOSE_ORDER.fetch_add(1, Ordering::SeqCst), 1);
        unsafe { drop(Box::from_raw(io.cast::<u8>())) };
    }

    unsafe extern "C-unwind" fn flush_after_failed_unwatch(cluster: *mut c_void) -> i32 {
        assert_eq!(cluster as usize, 7);
        assert_eq!(CLOSE_ORDER.fetch_add(1, Ordering::SeqCst), 1);
        0
    }

    unsafe extern "C-unwind" fn failed_flush(cluster: *mut c_void) -> i32 {
        assert_eq!(cluster as usize, 7);
        assert_eq!(CLOSE_ORDER.fetch_add(1, Ordering::SeqCst), 1);
        -libc::EIO
    }

    unsafe extern "C-unwind" fn flush(cluster: *mut c_void) -> i32 {
        assert_eq!(cluster as usize, 7);
        assert_eq!(CLOSE_ORDER.fetch_add(1, Ordering::SeqCst), 1);
        0
    }

    unsafe extern "C-unwind" fn check(_io: *mut c_void, _cookie: u64) -> i32 {
        1
    }

    unsafe extern "C" fn destroy(io: *mut c_void) {
        assert_eq!(CLOSE_ORDER.fetch_add(1, Ordering::SeqCst), 2);
        unsafe { drop(Box::from_raw(io.cast::<u8>())) };
    }

    unsafe extern "C" fn destroy_deferred(io: *mut c_void) {
        unsafe { destroy(io) };
        *DEFERRED_CLOSE_DONE.0.lock().unwrap() = true;
        DEFERRED_CLOSE_DONE.1.notify_all();
    }

    struct CallbackGate {
        entered: std::sync::mpsc::Sender<()>,
        release: Mutex<std::sync::mpsc::Receiver<()>>,
        timed_out: std::sync::atomic::AtomicBool,
    }
    unsafe extern "C" fn blocked_update(arg: *mut c_void) {
        let gate = unsafe { &*arg.cast::<CallbackGate>() };
        let _ = gate.entered.send(());
        if gate
            .release
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .recv_timeout(WAIT)
            .is_err()
        {
            rustyrados::diag!("WARNING TIMEOUT shared watch callback exceeded 5s (test release)");
            gate.timed_out.store(true, Ordering::Release);
        }
    }
    struct CallbackDrain {
        updates: Arc<ImageUpdates>,
        release: std::sync::mpsc::Sender<()>,
    }
    impl Drop for CallbackDrain {
        fn drop(&mut self) {
            let _ = self.release.send(());
            self.updates.close();
        }
    }
    fn shared_test_state(updates: Arc<ImageUpdates>) -> Arc<WatchState> {
        Arc::new(WatchState {
            protocol: WatchProtocol::ImageHeader,
            io: 0,
            object: CString::new("rbd_header.image1").unwrap(),
            head_source: None,
            ack,
            generation: AtomicU64::new(0),
            loss_status: AtomicI32::new(0),
            transport_lost: AtomicBool::new(false),
            managed: Arc::new(ManagedOwner::default()),
            identity: OnceLock::new(),
            current_cookie: AtomicU64::new(0),
            recovery: Mutex::new(None),
            gate: AtomicUsize::new(1),
            pending_acks: Mutex::new(Vec::new()),
            admin: Mutex::new(None),
            admin_requests: Mutex::new(None),
            updates: Mutex::new(Some(updates)),
            pending_callbacks: AtomicUsize::new(0),
            close_wait: Mutex::new(()),
            close_ready: Condvar::new(),
        })
    }
    fn await_callback(receiver: &std::sync::mpsc::Receiver<()>) {
        recv(receiver, "shared watch callback entry", WAIT, "test strand");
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
    fn ack_submission_errors_do_not_revoke_independent_watch_authority() {
        for error in [libc::ETIMEDOUT, libc::ENOENT] {
            let updates = ImageUpdates::new(0).unwrap();
            let mut state = shared_test_state(Arc::clone(&updates));
            Arc::get_mut(&mut state).unwrap().ack = rejected_ack;
            state.defer_ack(PendingAck {
                notify_id: error as u64,
                cookie: 23,
                response: Some(0),
            });
            assert_ne!(state.gate.load(Ordering::Acquire) & ACK_PENDING, 0);
            state.release_write();
            assert_eq!(state.gate.load(Ordering::Acquire), 0);
            assert!(state.lock_pending().is_empty());
            assert_eq!(state.loss_status.load(Ordering::Acquire), 0);
            assert_eq!(state.generation.load(Ordering::Acquire), 0);
            state.record_loss(-libc::ENOTCONN, "watch_error", Some(23));
            assert_eq!(state.loss_status.load(Ordering::Acquire), -libc::ENOTCONN);
            updates.close();
        }
    }

    #[test]
    fn peer_release_fences_long_scan_without_metadata_invalidation() {
        let updates = ImageUpdates::new(0).unwrap();
        let state = shared_test_state(Arc::clone(&updates));
        let client = rustyrbd::LockClientId {
            instance: 42,
            watch_cookie: 99,
        };
        state
            .managed
            .set_policy(super::super::LockPolicy::Automatic);
        state.managed.bind_release(Arc::new(|| Ok(())));
        state.managed.ready(client);
        let permit = WritePermit {
            owner_epoch: state.managed.epoch(),
            state: Arc::clone(&state),
            token: 0,
        };
        assert!(permit.check_generation(0).is_ok());
        assert_eq!(
            state.managed.request(
                rustyrbd::LockClientId {
                    instance: 43,
                    watch_cookie: 100
                },
                client
            ),
            Some(0)
        );
        assert_eq!(state.generation.load(Ordering::Acquire), 0);
        assert_eq!(updates.generation(), 0);
        assert_eq!(
            permit.check_generation(0),
            Err(WritePermitError::OwnershipRestart)
        );
        state.managed.ready(client);
        assert_eq!(
            permit.check_generation(0),
            Err(WritePermitError::OwnershipRestart)
        );
        drop(permit);
        updates.close();
    }

    #[test]
    fn long_scan_permit_rejects_loss_new_generation_and_close() {
        let updates = ImageUpdates::new(0).unwrap();
        let state = shared_test_state(Arc::clone(&updates));
        let permit = WritePermit {
            owner_epoch: state.managed.epoch(),
            state: Arc::clone(&state),
            token: 0,
        };
        assert!(permit.check_generation(0).is_ok());
        state.record_loss(-libc::ENOTCONN, "watch_error", Some(23));
        state.request_recovery();
        assert_eq!(
            permit.check_generation(0),
            Err(WritePermitError::Status(-libc::ENOTCONN))
        );
        state.loss_status.store(0, Ordering::Release);
        assert_eq!(
            permit.check_generation(0),
            Err(WritePermitError::Status(-libc::EAGAIN))
        );
        state.gate.fetch_or(CLOSING, Ordering::AcqRel);
        assert_eq!(
            permit.check_generation(1),
            Err(WritePermitError::Status(-libc::ESHUTDOWN))
        );
        drop(permit);
        updates.close();
    }

    #[test]
    fn committed_close_empty_ack_bypasses_active_write_for_quiesce_and_metadata() {
        let _guard = TEST_LOCK.lock().unwrap();
        for quiesce in [false, true] {
            ACKS.store(0, Ordering::SeqCst);
            let updates = ImageUpdates::new(0).unwrap();
            updates.bind_close_check(Arc::new(|| true)).unwrap();
            let state = shared_test_state(Arc::clone(&updates));
            let permit = WritePermit {
                owner_epoch: 0,
                state: Arc::clone(&state),
                token: 0,
            };
            if quiesce {
                state.quiesce(rustyrbd::AsyncRequestId::default(), 11, 23);
            } else {
                state.notify(11, 23);
            }
            assert_eq!(ACKS.load(Ordering::SeqCst), 1);
            assert_eq!(state.pending_callbacks.load(Ordering::Acquire), 0);
            assert_eq!(state.gate.load(Ordering::Acquire), 1);
            assert!(state.lock_pending().is_empty());
            drop(permit);
            assert_eq!(ACKS.load(Ordering::SeqCst), 1);
            assert_eq!(state.gate.load(Ordering::Acquire), 0);
            updates.close();
        }
    }

    #[test]
    fn shared_header_ack_waits_for_both_callback_and_write_in_either_order() {
        let _guard = TEST_LOCK.lock().unwrap();
        for write_first in [false, true] {
            ACKS.store(0, Ordering::SeqCst);
            let updates = ImageUpdates::new(0).unwrap();
            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let gate = Box::new(CallbackGate {
                entered: entered_tx,
                release: Mutex::new(release_rx),
                timed_out: std::sync::atomic::AtomicBool::new(false),
            });
            // Drain accepted argument ownership before the boxed gate on unwind.
            let drain = CallbackDrain {
                updates: Arc::clone(&updates),
                release: release_tx,
            };
            let handle = updates
                .register(
                    blocked_update,
                    ptr::from_ref(gate.as_ref()).cast_mut().cast(),
                )
                .unwrap();
            let state = shared_test_state(Arc::clone(&updates));
            let permit = WritePermit {
                owner_epoch: state.managed.epoch(),
                state: Arc::clone(&state),
                token: 0,
            };
            state.notify(11, 23);
            await_callback(&entered_rx);
            assert_eq!(state.generation.load(Ordering::Acquire), 1);
            assert_eq!(ACKS.load(Ordering::SeqCst), 0);
            if write_first {
                drop(permit);
                assert_eq!(
                    ACKS.load(Ordering::SeqCst),
                    0,
                    "write completion passed unfinished callback"
                );
                drain.release.send(()).unwrap();
                updates.flush();
            } else {
                drain.release.send(()).unwrap();
                updates.flush();
                assert_eq!(
                    ACKS.load(Ordering::SeqCst),
                    0,
                    "callback completion passed unfinished write"
                );
                drop(permit);
            }
            assert_eq!(ACKS.load(Ordering::SeqCst), 1);
            assert_eq!(state.pending_callbacks.load(Ordering::Acquire), 0);
            assert_eq!(updates.unregister(handle), 0);
            assert!(!gate.timed_out.load(Ordering::Acquire));
        }
    }

    #[test]
    fn shared_close_drains_callbacks_and_empty_acks_closing_malformed_input() {
        let _guard = TEST_LOCK.lock().unwrap();
        ACKS.store(0, Ordering::SeqCst);
        let updates = ImageUpdates::new(0).unwrap();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let gate = Box::new(CallbackGate {
            entered: entered_tx,
            release: Mutex::new(release_rx),
            timed_out: std::sync::atomic::AtomicBool::new(false),
        });
        let drain = CallbackDrain {
            updates: Arc::clone(&updates),
            release: release_tx,
        };
        updates
            .register(
                blocked_update,
                ptr::from_ref(gate.as_ref()).cast_mut().cast(),
            )
            .unwrap();
        let state = shared_test_state(Arc::clone(&updates));
        let permit = WritePermit {
            owner_epoch: state.managed.epoch(),
            state: Arc::clone(&state),
            token: 0,
        };
        state.notify(11, 23);
        await_callback(&entered_rx);
        drop(permit);
        let closer_state = Arc::clone(&state);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let closer = std::thread::spawn(move || {
            closer_state.begin_close();
            let _ = done_tx.send(());
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while state.gate.load(Ordering::Acquire) & CLOSING == 0 {
            if std::time::Instant::now() >= deadline {
                deadline::testkit::timeout(
                    "shared watch close gate",
                    std::time::Duration::from_secs(5),
                    "test close",
                );
            }
            std::thread::yield_now();
        }
        assert!(done_rx.try_recv().is_err());
        let token = NEXT_TOKEN.fetch_add(1, Ordering::Relaxed);
        lock_registry().insert(token, Arc::clone(&state));
        let mut malformed = [7u8];
        unsafe {
            notified(
                token as *mut c_void,
                11,
                23,
                0,
                malformed.as_mut_ptr().cast(),
                1,
            )
        };
        lock_registry().remove(&token);
        assert_eq!(
            ACKS.load(Ordering::SeqCst),
            1,
            "closing malformed input requires immediate empty ACK"
        );
        assert_eq!(state.generation.load(Ordering::Acquire), 1);
        drain.release.send(()).unwrap();
        await_callback(&done_rx);
        closer.join().unwrap();
        updates.flush();
        assert_eq!(ACKS.load(Ordering::SeqCst), 2);
        assert!(!gate.timed_out.load(Ordering::Acquire));
    }

    #[test]
    fn lock_hints_ack_without_metadata_invalidation_or_waiting_for_data_writes() {
        let _guard = TEST_LOCK.lock().unwrap();
        for protocol in [WatchProtocol::ImageHeader, WatchProtocol::Metadata] {
            ACKS.store(0, Ordering::SeqCst);
            let state = Arc::new(WatchState {
                protocol,
                io: 0,
                object: CString::new("rbd_header.image1").unwrap(),
                head_source: None,
                ack,
                generation: AtomicU64::new(0),
                loss_status: AtomicI32::new(0),
                transport_lost: AtomicBool::new(false),
                managed: Arc::new(ManagedOwner::default()),
                identity: OnceLock::new(),
                current_cookie: AtomicU64::new(0),
                recovery: Mutex::new(None),
                gate: AtomicUsize::new(1),
                pending_acks: Mutex::new(Vec::new()),
                admin: Mutex::new(None),
                admin_requests: Mutex::new(None),
                updates: Mutex::new(None),
                pending_callbacks: AtomicUsize::new(0),
                close_wait: Mutex::new(()),
                close_ready: Condvar::new(),
            });
            let token = NEXT_TOKEN.fetch_add(1, Ordering::Relaxed);
            lock_registry().insert(token, Arc::clone(&state));
            let permit = WritePermit {
                owner_epoch: state.managed.epoch(),
                state: Arc::clone(&state),
                token,
            };
            let mut acquired = vec![7u8, 1, 20, 0, 0, 0];
            acquired.extend_from_slice(&0u32.to_le_bytes());
            acquired.extend_from_slice(&4u64.to_le_bytes());
            acquired.extend_from_slice(&7u64.to_le_bytes());
            unsafe {
                notified(
                    token as *mut c_void,
                    11,
                    23,
                    0,
                    acquired.as_mut_ptr().cast(),
                    acquired.len(),
                )
            };
            if matches!(protocol, WatchProtocol::ImageHeader) {
                assert_eq!(state.generation.load(Ordering::Acquire), 0);
                assert_eq!(ACKS.load(Ordering::SeqCst), 1);
                let mut malformed = [7u8];
                unsafe {
                    notified(
                        token as *mut c_void,
                        11,
                        23,
                        0,
                        malformed.as_mut_ptr().cast(),
                        malformed.len(),
                    )
                };
                assert_eq!(state.generation.load(Ordering::Acquire), 0);
                assert_eq!(ACKS.load(Ordering::SeqCst), 1);
            } else {
                // Journal/raw metadata notifications retain their own protocol.
                assert_eq!(state.generation.load(Ordering::Acquire), 1);
                assert_eq!(ACKS.load(Ordering::SeqCst), 0);
            }
            drop(permit);
            assert_eq!(ACKS.load(Ordering::SeqCst), 1);
            lock_registry().remove(&token);
        }
    }

    #[test]
    fn callback_state_survives_until_unwatch_flush_then_token_becomes_inert() {
        fn assert_send<T: Send>() {}
        assert_send::<WritePermit>();
        let _guard = TEST_LOCK.lock().unwrap();
        ACKS.store(0, Ordering::SeqCst);
        CLOSE_ORDER.store(0, Ordering::SeqCst);
        let io = Box::into_raw(Box::new(0u8)).cast();
        let token = NEXT_TOKEN
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                value.checked_add(1)
            })
            .unwrap();
        let state = Arc::new(WatchState {
            protocol: WatchProtocol::ImageHeader,
            io: io as usize,
            object: CString::new("rbd_header.image1").unwrap(),
            head_source: None,
            ack,
            generation: AtomicU64::new(0),
            loss_status: AtomicI32::new(0),
            transport_lost: AtomicBool::new(false),
            managed: Arc::new(ManagedOwner::default()),
            identity: OnceLock::new(),
            current_cookie: AtomicU64::new(23),
            recovery: Mutex::new(None),
            gate: AtomicUsize::new(0),
            pending_acks: Mutex::new(Vec::new()),
            admin: Mutex::new(None),
            admin_requests: Mutex::new(None),
            updates: Mutex::new(None),
            pending_callbacks: AtomicUsize::new(0),
            close_wait: Mutex::new(()),
            close_ready: Condvar::new(),
        });
        lock_registry().insert(token, Arc::clone(&state));
        let watch = HeaderWatch {
            io,
            cluster: 7usize as *mut c_void,
            pool: 1,
            namespace: Vec::new(),
            cookie: 23,
            prior_unwatch: Vec::new(),
            instance: None,
            announcements: None,
            token,
            state,
            fns: WatchFns {
                watch: start,
                unwatch,
                flush,
                check,
                ack,
            },
            destroy,
            active: true,
            retiring: false,
            header_gone: false,
        };
        let arg = token as *mut c_void;
        let permit = watch.admit_write(0).expect("healthy watched write");
        let second_permit = watch.admit_write(0).expect("concurrent watched write");
        unsafe { notified(arg, 11, 23, 0, ptr::null_mut(), 0) };
        unsafe { notified(arg, 11, 23, 0, ptr::null_mut(), 0) };
        assert_eq!(watch.generation(), 2);
        assert_eq!(ACKS.load(Ordering::SeqCst), 0);
        assert!(matches!(watch.admit_write(0), Err(WatchedHeadError::Stale)));
        drop(permit);
        assert_eq!(ACKS.load(Ordering::SeqCst), 0);
        drop(second_permit);
        assert_eq!(watch.check(), 1);
        assert_eq!(ACKS.load(Ordering::SeqCst), 2);
        let close_permit = watch.admit_write(2).expect("permit survives close start");
        unsafe { watch_error(arg, 23, -libc::ENOTCONN) };
        assert_eq!(watch.loss_status(), -libc::ENOTCONN);
        assert_eq!(watch.check(), -libc::ENOTCONN);
        watch.state.loss_status.store(0, Ordering::Release);
        let state = Arc::clone(&watch.state);
        let (closed_tx, closed_rx) = std::sync::mpsc::channel();
        let closer = std::thread::spawn(move || {
            state.begin_close();
            closed_tx.send(()).expect("close observation receiver");
        });
        let deadline = std::time::Instant::now() + WAIT;
        while watch.state.gate.load(Ordering::Acquire) & CLOSING == 0 {
            if std::time::Instant::now() >= deadline {
                deadline::testkit::timeout("watch close gate", WAIT, "close start");
            }
            std::thread::yield_now();
        }
        unsafe { watch_error(arg, 23, -libc::ENOTCONN) };
        assert_eq!(watch.loss_status(), 0);
        assert!(closed_rx.try_recv().is_err());
        drop(close_permit);
        recv(
            &closed_rx,
            "RBD watch close",
            WAIT,
            "waits for permit release",
        );
        closer.join().expect("watch close gate");
        assert_eq!(watch.close(), 0);
        assert_eq!(CLOSE_ORDER.load(Ordering::SeqCst), 3);
        assert!(state_for(arg).is_none());
        unsafe { notified(arg, 11, 23, 0, ptr::null_mut(), 0) };
        assert_eq!(ACKS.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn failed_unwatch_keeps_callback_state_and_ioctx_reachable() {
        let _guard = TEST_LOCK.lock().unwrap();
        ACKS.store(0, Ordering::SeqCst);
        CLOSE_ORDER.store(0, Ordering::SeqCst);
        let io = Box::into_raw(Box::new(0u8)).cast();
        let token = NEXT_TOKEN
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                value.checked_add(1)
            })
            .unwrap();
        let state = Arc::new(WatchState {
            protocol: WatchProtocol::ImageHeader,
            io: io as usize,
            object: CString::new("rbd_header.image1").unwrap(),
            head_source: None,
            ack,
            generation: AtomicU64::new(0),
            loss_status: AtomicI32::new(0),
            transport_lost: AtomicBool::new(false),
            managed: Arc::new(ManagedOwner::default()),
            identity: OnceLock::new(),
            current_cookie: AtomicU64::new(0),
            recovery: Mutex::new(None),
            gate: AtomicUsize::new(0),
            pending_acks: Mutex::new(Vec::new()),
            admin: Mutex::new(None),
            admin_requests: Mutex::new(None),
            updates: Mutex::new(None),
            pending_callbacks: AtomicUsize::new(0),
            close_wait: Mutex::new(()),
            close_ready: Condvar::new(),
        });
        lock_registry().insert(token, Arc::clone(&state));
        let watch = HeaderWatch {
            io,
            cluster: 7usize as *mut c_void,
            pool: 1,
            namespace: Vec::new(),
            cookie: 23,
            prior_unwatch: Vec::new(),
            instance: None,
            announcements: None,
            token,
            state,
            fns: WatchFns {
                watch: start,
                unwatch: failed_unwatch,
                flush: flush_after_failed_unwatch,
                check,
                ack,
            },
            destroy,
            active: true,
            retiring: false,
            header_gone: false,
        };
        assert_eq!(watch.close(), -libc::EIO);
        assert_eq!(CLOSE_ORDER.load(Ordering::SeqCst), 2);
        let arg = token as *mut c_void;
        assert!(state_for(arg).is_some());
        unsafe { notified(arg, 11, 23, 0, ptr::null_mut(), 0) };
        assert_eq!(ACKS.load(Ordering::SeqCst), 1);
        // The failed cleanup keeps the ioctx and callback state. Symbols come
        // from the consumer-owned RTLD_DEFAULT instance; callers must keep it
        // and this crate loaded after an uncertain close.
        lock_registry().remove(&token);
        unsafe { drop(Box::from_raw(io.cast::<u8>())) };
    }

    #[test]
    fn blocklisted_unwatch_releases_only_after_local_absence_and_flush_proof() {
        let _guard = TEST_LOCK.lock().unwrap();
        CLOSE_ORDER.store(0, Ordering::SeqCst);
        let io = Box::into_raw(Box::new(0u8)).cast();
        let token = NEXT_TOKEN
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                value.checked_add(1)
            })
            .unwrap();
        let state = shared_test_state(ImageUpdates::new(0).unwrap());
        state.gate.store(0, Ordering::Release);
        lock_registry().insert(token, Arc::clone(&state));
        let watch = HeaderWatch {
            io,
            cluster: 7usize as *mut c_void,
            pool: 1,
            namespace: Vec::new(),
            cookie: 0,
            prior_unwatch: vec![(23, -super::super::CEPH_EBLOCKLISTED)],
            instance: None,
            announcements: None,
            token,
            state,
            fns: WatchFns {
                watch: start,
                unwatch,
                flush: flush_without_current_watch,
                check: check_absent_before_flush,
                ack,
            },
            destroy: destroy_without_current_watch,
            active: true,
            retiring: false,
            header_gone: false,
        };
        assert_eq!(watch.close(), -super::super::CEPH_EBLOCKLISTED);
        assert_eq!(CLOSE_ORDER.load(Ordering::SeqCst), 2);
        assert!(state_for(token as *mut c_void).is_none());
    }

    #[test]
    fn blocklisted_unwatch_with_present_cookie_retains_callback_state() {
        let _guard = TEST_LOCK.lock().unwrap();
        CLOSE_ORDER.store(0, Ordering::SeqCst);
        let io = Box::into_raw(Box::new(0u8)).cast();
        let token = NEXT_TOKEN
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                value.checked_add(1)
            })
            .unwrap();
        let state = shared_test_state(ImageUpdates::new(0).unwrap());
        state.gate.store(0, Ordering::Release);
        lock_registry().insert(token, Arc::clone(&state));
        let watch = HeaderWatch {
            io,
            cluster: 7usize as *mut c_void,
            pool: 1,
            namespace: Vec::new(),
            cookie: 0,
            prior_unwatch: vec![(23, -super::super::CEPH_EBLOCKLISTED)],
            instance: None,
            announcements: None,
            token,
            state,
            fns: WatchFns {
                watch: start,
                unwatch,
                flush: flush_without_current_watch,
                check: check_still_present,
                ack,
            },
            destroy: destroy_without_current_watch,
            active: true,
            retiring: false,
            header_gone: false,
        };
        assert_eq!(watch.close(), -super::super::CEPH_EBLOCKLISTED);
        assert_eq!(CLOSE_ORDER.load(Ordering::SeqCst), 1);
        assert!(state_for(token as *mut c_void).is_some());
        lock_registry().remove(&token);
        unsafe { drop(Box::from_raw(io.cast::<u8>())) };
    }

    #[test]
    fn blocklisted_unwatch_requires_absence_proof_for_every_failed_cookie() {
        let _guard = TEST_LOCK.lock().unwrap();
        CLOSE_ORDER.store(0, Ordering::SeqCst);
        let io = Box::into_raw(Box::new(0u8)).cast();
        let token = NEXT_TOKEN
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                value.checked_add(1)
            })
            .unwrap();
        let state = shared_test_state(ImageUpdates::new(0).unwrap());
        state.gate.store(0, Ordering::Release);
        lock_registry().insert(token, Arc::clone(&state));
        let watch = HeaderWatch {
            io,
            cluster: 7usize as *mut c_void,
            pool: 1,
            namespace: Vec::new(),
            cookie: 0,
            prior_unwatch: vec![
                (23, -super::super::CEPH_EBLOCKLISTED),
                (24, -super::super::CEPH_EBLOCKLISTED),
            ],
            instance: None,
            announcements: None,
            token,
            state,
            fns: WatchFns {
                watch: start,
                unwatch,
                flush: flush_without_current_watch,
                check: one_of_two_cookies_present,
                ack,
            },
            destroy: destroy_without_current_watch,
            active: true,
            retiring: false,
            header_gone: false,
        };
        assert_eq!(watch.close(), -super::super::CEPH_EBLOCKLISTED);
        assert_eq!(CLOSE_ORDER.load(Ordering::SeqCst), 1);
        assert!(state_for(token as *mut c_void).is_some());
        lock_registry().remove(&token);
        unsafe { drop(Box::from_raw(io.cast::<u8>())) };
    }

    #[test]
    fn failed_flush_keeps_registry_and_ioctx_until_a_callback_drain_proof() {
        let _guard = TEST_LOCK.lock().unwrap();
        CLOSE_ORDER.store(0, Ordering::SeqCst);
        let io = Box::into_raw(Box::new(0u8)).cast();
        let token = NEXT_TOKEN
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                value.checked_add(1)
            })
            .unwrap();
        let state = Arc::new(WatchState {
            protocol: WatchProtocol::ImageHeader,
            io: io as usize,
            object: CString::new("rbd_header.image1").unwrap(),
            head_source: None,
            ack,
            generation: AtomicU64::new(0),
            loss_status: AtomicI32::new(0),
            transport_lost: AtomicBool::new(false),
            managed: Arc::new(ManagedOwner::default()),
            identity: OnceLock::new(),
            current_cookie: AtomicU64::new(0),
            recovery: Mutex::new(None),
            gate: AtomicUsize::new(0),
            pending_acks: Mutex::new(Vec::new()),
            admin: Mutex::new(None),
            admin_requests: Mutex::new(None),
            updates: Mutex::new(None),
            pending_callbacks: AtomicUsize::new(0),
            close_wait: Mutex::new(()),
            close_ready: Condvar::new(),
        });
        lock_registry().insert(token, Arc::clone(&state));
        let watch = HeaderWatch {
            io,
            cluster: 7usize as *mut c_void,
            pool: 1,
            namespace: Vec::new(),
            cookie: 23,
            prior_unwatch: Vec::new(),
            instance: None,
            announcements: None,
            token,
            state,
            fns: WatchFns {
                watch: start,
                unwatch,
                flush: failed_flush,
                check,
                ack,
            },
            destroy,
            active: true,
            retiring: true,
            header_gone: false,
        };
        assert_eq!(watch.close(), -libc::EIO);
        assert_eq!(CLOSE_ORDER.load(Ordering::SeqCst), 2);
        assert!(state_for(token as *mut c_void).is_some());
        // The failure path intentionally retains the provider resources;
        // this test owns the fake context and removes it after checking.
        lock_registry().remove(&token);
        unsafe { drop(Box::from_raw(io.cast::<u8>())) };
    }
}
