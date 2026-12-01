// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Opaque librados C context ownership for the image ABI boundary.

use rustyrados::diag;
use rustyrbd::{ImageHeader, JournalObjectRecord, JournalObjectStream, ParentSpec};
#[cfg(feature = "experimental-open")]
use std::ffi::c_int;
use std::{
    ffi::{CStr, CString, c_char, c_void},
    ptr,
};

/// Ceph's connection blocklist status, independent of the host errno table.
#[cfg(feature = "experimental-write")]
pub(crate) const CEPH_EBLOCKLISTED: i32 = 108;

mod class_read;
pub use class_read::ClassReadError;
#[cfg(feature = "experimental-write")]
mod create_image;
#[cfg(feature = "experimental-write")]
pub(crate) use create_image::CreateGeometry;
#[cfg(feature = "experimental-write")]
pub(crate) use create_image::CreateJournal;
#[cfg(feature = "experimental-write")]
pub(crate) use create_image::random_image_id;
mod head_refresh;
pub use head_refresh::HeadObserveError;
mod image_head;
#[cfg(feature = "experimental-open")]
mod mon_command;
#[cfg(feature = "experimental-open")]
mod pool_name;
#[cfg(feature = "experimental-write")]
pub(crate) use image_head::LEGACY_HEADER_MAX_BYTES;
#[cfg(feature = "experimental-open")]
pub(crate) use image_head::restart_on_header_change;
pub use image_head::{ImageHeadObservation, ImageHeadObserveError};
#[cfg(feature = "experimental-open")]
pub use image_head::{LegacyHead, LegacyObserveError};
#[cfg(feature = "experimental-open")]
pub(crate) use mon_command::MonCommand;
#[cfg(feature = "experimental-open")]
pub(crate) mod image_list;
#[cfg(feature = "experimental-write")]
mod migration_source;
#[cfg(feature = "experimental-open")]
pub(crate) use image_list::DirectoryEntries;
#[cfg(feature = "experimental-write")]
pub(crate) use migration_source::MigrationConfigKeys;
mod snapshot_refresh;
pub use snapshot_refresh::SnapshotObserveError;
#[cfg(feature = "experimental-write")]
pub mod legacy_directory;
#[cfg(feature = "experimental-write")]
pub(crate) mod write_data;
#[cfg(feature = "experimental-write")]
pub(crate) use write_data::MetadataWriteCondition;
#[cfg(all(test, feature = "experimental-write"))]
pub(crate) use write_data::test_ops;
#[cfg(feature = "experimental-write")]
pub use write_data::{CompareWriteOutcome, SparseMutation, WriteLane};
#[cfg(feature = "experimental-open")]
mod image_updates;
#[cfg(feature = "experimental-open")]
mod update_watch;
#[cfg(feature = "experimental-open")]
pub(crate) use image_updates::ImageUpdates;
#[cfg(feature = "experimental-open")]
pub(crate) use image_updates::QuiesceWatchers;
#[cfg(feature = "experimental-open")]
pub use image_updates::UpdateCallback;
#[cfg(feature = "experimental-open")]
pub(crate) use update_watch::UpdateWatch;
#[cfg(feature = "experimental-open")]
mod object_map;
#[cfg(feature = "experimental-open")]
pub use object_map::ObjectMap;
#[cfg(feature = "experimental-write")]
pub(crate) use object_map::map_decode_errno;
#[cfg(feature = "experimental-write")]
mod lock_break;
#[cfg(feature = "experimental-write")]
mod lock_request;
#[cfg(feature = "experimental-write")]
pub(crate) use lock_request::{
    AdminOperationTransport, LockRequestTransport, QuiesceRequestTransport,
};
#[cfg(feature = "experimental-write")]
mod managed_owner;
#[cfg(feature = "experimental-write")]
pub(crate) use lock_break::BlocklistSettings;
#[cfg(feature = "experimental-write")]
pub(crate) use managed_owner::{LockFeatureFollow, LockPolicy, ManagedOwner, RequestBlock};
#[cfg(feature = "experimental-write")]
mod header_watch;
#[cfg(feature = "experimental-write")]
pub use header_watch::{
    AdminAdmission, AdminOp, HeadSource, HeaderWatch, WatchedHeadError, WatchedHeadObservation,
    WritePermit,
};
#[cfg(feature = "experimental-write")]
pub(crate) use header_watch::{RecoveryCancelled, WatchReadGate, WritePermitError};
#[cfg(feature = "experimental-write")]
mod admin_requests;
#[cfg(feature = "experimental-write")]
mod announcements;
#[cfg(all(feature = "experimental-write", test))]
pub(crate) use admin_requests::{Accept, ProgressTransport};
#[cfg(feature = "experimental-write")]
pub(crate) use admin_requests::{AdminExecutor, AdminService, Execution};
#[cfg(feature = "experimental-write")]
mod header_lock;
#[cfg(feature = "experimental-write")]
pub use header_lock::HeaderLockLease;
#[cfg(feature = "experimental-write")]
mod object_map_lock;
#[cfg(feature = "experimental-write")]
pub use object_map_lock::{MapHeaderLeases, ObjectMapLockLease};
#[cfg(feature = "experimental-write")]
pub(crate) use object_map_lock::{
    PreparedMapAccess, PreparedMapLeases, invalidate_map_header, set_flags_payload,
};
#[cfg(feature = "experimental-write")]
mod bootstrap;
#[cfg(all(test, feature = "experimental-write"))]
mod legacy_lock_tests;
#[cfg(all(test, feature = "experimental-write"))]
mod legacy_write_tests;
#[cfg(test)]
mod migration_parent;
#[cfg(feature = "experimental-write")]
pub(crate) use bootstrap::Remote;
/// Fake provider for the NON_PRIMARY read-only gate matrix (WP-4 B).
#[cfg(all(test, feature = "experimental-write"))]
pub(crate) mod non_primary_fake;
#[cfg(feature = "experimental-open")]
mod object_revisions;
#[cfg(all(
    feature = "experimental-open",
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64"
))]
mod provider_cpp;
#[cfg(all(
    test,
    feature = "experimental-open",
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64"
))]
mod provider_shim;
#[cfg(all(
    feature = "experimental-open",
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64"
))]
pub(crate) mod sparse_read;
#[cfg(feature = "experimental-open")]
mod watchers;
pub(crate) use rados_provider::Symbols;
#[cfg(feature = "experimental-write")]
pub(crate) use watchers::Watcher;

#[cfg(feature = "experimental-open")]
type NotifyAck =
    unsafe extern "C-unwind" fn(*mut c_void, *const c_char, u64, u64, *const c_char, i32) -> i32;

/// Contain one Rust panic at a callback the provider invokes.
///
/// The caller is C++ provider code (librados), so a Rust panic must never
/// unwind out of this frame (doc/adr/0745-rbd-provider-foreign-boundary.md).
/// Returns `true` when a panic was contained; the callback then returns
/// without a fabricated result and the caller runs its recovery path. A
/// foreign C++ exception is not a Rust panic and is never caught here: it
/// terminates the process at the runtime's containment point with a loud
/// message instead of becoming a fabricated success.
#[cfg(feature = "experimental-open")]
pub(crate) fn contain_callback_panic(source: &str, body: impl FnOnce()) -> bool {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(body)) {
        Ok(()) => false,
        Err(payload) => {
            let message = payload
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                .unwrap_or("<non-string panic payload>");
            diag!("WARNING RBD provider callback panicked (source={source}, panic={message})");
            true
        }
    }
}

#[cfg(feature = "experimental-open")]
/// Decode borrowed provider callback storage without escaping its lifetime.
/// # Safety
/// Non-null payload points to `length` readable bytes during this call.
unsafe fn decode_notification(
    payload: *const c_void,
    length: usize,
) -> Result<rustyrbd::HeaderNotify, rustyrbd::NotifyDecodeError> {
    if length == 0 {
        return rustyrbd::decode_header_notify(&[]);
    }
    if payload.is_null() || length > isize::MAX as usize {
        return Err(rustyrbd::NotifyDecodeError::Truncated);
    }
    let bytes = unsafe { std::slice::from_raw_parts(payload.cast::<u8>(), length) };
    rustyrbd::decode_header_notify(bytes)
}

type GetCluster = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
type GetId = unsafe extern "C" fn(*mut c_void) -> i64;
type GetNamespace = unsafe extern "C" fn(*mut c_void, *mut c_char, u32) -> i32;
#[cfg(feature = "experimental-write")]
type PoolList = unsafe extern "C" fn(*mut c_void, *mut c_char, usize) -> i32;
#[cfg(feature = "experimental-write")]
type PoolLookup = unsafe extern "C" fn(*mut c_void, *const c_char) -> i64;
type Create2 = unsafe extern "C" fn(*mut c_void, i64, *mut *mut c_void) -> i32;
type SetNamespace = unsafe extern "C" fn(*mut c_void, *const c_char);
type Destroy = unsafe extern "C" fn(*mut c_void);
type Read = unsafe extern "C" fn(*mut c_void, *const c_char, *mut c_char, usize, u64) -> i32;
type Stat = unsafe extern "C" fn(*mut c_void, *const c_char, *mut u64, *mut libc::time_t) -> i32;
#[cfg(feature = "experimental-write")]
type Write = unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char, usize, u64) -> i32;
#[cfg(feature = "experimental-write")]
type SetWriteContext = unsafe extern "C" fn(*mut c_void, u64, *mut u64, i32) -> i32;
type SnapSetRead = unsafe extern "C" fn(*mut c_void, u64);
#[cfg(feature = "experimental-open")]
type ListLockers = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const c_char,
    *mut i32,
    *mut c_char,
    *mut usize,
    *mut c_char,
    *mut usize,
    *mut c_char,
    *mut usize,
    *mut c_char,
    *mut usize,
) -> isize;

/// The owned result of listing the RBD lockers on a head object.
#[cfg(feature = "experimental-open")]
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ListedLockers {
    pub(crate) exclusive: i32,
    pub(crate) tag: Vec<u8>,
    pub(crate) clients: Vec<Vec<u8>>,
    pub(crate) cookies: Vec<Vec<u8>>,
    pub(crate) addrs: Vec<Vec<u8>>,
}

/// The address text `rbd_list_lockers` reports: the socket address and
/// nonce without the msgr type prefix (`v1:`, `v2:`, `cidr:`).
#[cfg(feature = "experimental-open")]
fn legacy_addr(address: Vec<u8>) -> Vec<u8> {
    for prefix in [&b"v1:"[..], b"v2:", b"cidr:"] {
        if let Some(rest) = address.strip_prefix(prefix) {
            return rest.to_vec();
        }
    }
    address
}

/// Split a NUL-separated byte buffer into its individual entries.
#[cfg(feature = "experimental-open")]
fn split_nul(buffer: &[u8]) -> Vec<Vec<u8>> {
    let mut entries = Vec::new();
    let mut start = 0usize;
    for (index, &byte) in buffer.iter().enumerate() {
        if byte == 0 {
            entries.push(buffer[start..index].to_vec());
            start = index + 1;
        }
    }
    if start < buffer.len() {
        entries.push(buffer[start..].to_vec());
    }
    entries
}
#[cfg(feature = "experimental-write")]
type LockExclusive = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const c_char,
    *const c_char,
    *const c_char,
    *const c_void,
    u8,
) -> i32;
#[cfg(feature = "experimental-write")]
type LockShared = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const c_char,
    *const c_char,
    *const c_char,
    *const c_char,
    *const c_void,
    u8,
) -> i32;
#[cfg(feature = "experimental-write")]
type LockUnlock =
    unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char, *const c_char) -> i32;
/// The `rados_notify2` ABI: notify the watchers of one object.
#[cfg(feature = "experimental-write")]
type Notify = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const c_char,
    i32,
    u64,
    *mut *mut c_char,
    *mut usize,
) -> i32;
/// The `rados_buffer_free` ABI for one notify reply buffer.
#[cfg(feature = "experimental-write")]
type NotifyBufferFree = unsafe extern "C" fn(*mut c_char);
/// The `rados_conf_get` ABI for effective local client configuration.
#[cfg(feature = "experimental-open")]
pub(crate) type ConfGet =
    unsafe extern "C" fn(*mut c_void, *const c_char, *mut c_char, usize) -> c_int;
#[cfg(feature = "experimental-aio")]
type AioCallback = Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>;
#[cfg(feature = "experimental-aio")]
type AioCreate =
    unsafe extern "C" fn(*mut c_void, AioCallback, AioCallback, *mut *mut c_void) -> i32;
#[cfg(feature = "experimental-aio")]
type AioRead =
    unsafe extern "C" fn(*mut c_void, *const c_char, *mut c_void, *mut c_char, usize, u64) -> i32;
#[cfg(all(feature = "experimental-aio", feature = "experimental-write"))]
type AioWrite =
    unsafe extern "C" fn(*mut c_void, *const c_char, *mut c_void, *const c_char, usize, u64) -> i32;
/// `rustyrados_aio_writev` / `rustyrados_aio_readv` (librustyrados private extension): one object write / read whose
/// payload is a gather / scatter list.
#[cfg(feature = "experimental-aio")]
type AioVector = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *mut c_void,
    *const libc::iovec,
    c_int,
    u64,
) -> i32;
#[cfg(feature = "experimental-aio")]
type AioResult = unsafe extern "C" fn(*mut c_void) -> i32;
#[cfg(feature = "experimental-aio")]
type AioRelease = unsafe extern "C" fn(*mut c_void);

#[cfg(feature = "experimental-aio")]
#[derive(Clone, Copy)]
pub(crate) struct RadosAioFns {
    create: AioCreate,
    read: AioRead,
    #[cfg(feature = "experimental-write")]
    write: AioWrite,
    /// Gather write of the provider, when it has one (librustyrados).
    #[cfg(feature = "experimental-write")]
    writev: Option<AioVector>,
    /// Scatter read of the provider, when it has one (librustyrados).
    readv: Option<AioVector>,
    result: AioResult,
    release: AioRelease,
}

/// Provider AIO entry points that refuse every call (`-ENOSYS`).
#[cfg(all(test, feature = "experimental-aio", feature = "experimental-write"))]
pub(crate) fn unsupported_aio_fns() -> RadosAioFns {
    tests::fns().aio
}

/// Provider entry points and callback state of one pipelined object write.
#[cfg(all(feature = "experimental-aio", feature = "experimental-write"))]
pub(crate) struct PipelinedSubmit {
    pub aio: RadosAioFns,
    pub arg: *mut c_void,
    pub callback: unsafe extern "C" fn(*mut c_void, *mut c_void),
}

#[cfg(feature = "experimental-aio")]
pub(crate) struct RadosAioReadRequest {
    pub io: *mut c_void,
    pub object: *const c_char,
    pub buffer: *mut c_char,
    pub length: usize,
    pub offset: u64,
}

#[cfg(feature = "experimental-aio")]
impl RadosAioFns {
    /// Submit one object-local read. A successful submission gives the RADOS
    /// callback ownership of `arg`; a rejected submission invokes no callback.
    ///
    /// # Safety
    /// `io`, `object`, and `buffer` stay valid through the callback. `arg`
    /// points to the operation state consumed by that callback exactly once.
    pub(crate) unsafe fn submit_read(
        self,
        request: RadosAioReadRequest,
        arg: *mut c_void,
        callback: unsafe extern "C" fn(*mut c_void, *mut c_void),
    ) -> i32 {
        let mut completion = ptr::null_mut();
        let created = unsafe { (self.create)(arg, Some(callback), None, &mut completion) };
        if created != 0 {
            if !completion.is_null() {
                unsafe { (self.release)(completion) };
            }
            return created;
        }
        if completion.is_null() {
            return -libc::EIO;
        }
        let submitted = unsafe {
            (self.read)(
                request.io,
                request.object,
                completion,
                request.buffer,
                request.length,
                request.offset,
            )
        };
        if submitted != 0 {
            unsafe { (self.release)(completion) };
        }
        submitted
    }

    /// The provider has a scatter read (`rustyrados_aio_readv`).
    pub(crate) fn has_readv(self) -> bool {
        self.readv.is_some()
    }

    /// [`Self::submit_read`] of one object range into a scatter list
    /// (`request.buffer` / `request.length` describe the whole range; the
    /// pieces in `iov` cover it in order). Only with [`Self::has_readv`].
    ///
    /// # Safety
    /// As [`Self::submit_read`], for every piece of `iov`; the list itself is
    /// read only during this call.
    pub(crate) unsafe fn submit_readv(
        self,
        request: RadosAioReadRequest,
        iov: &[libc::iovec],
        arg: *mut c_void,
        callback: unsafe extern "C" fn(*mut c_void, *mut c_void),
    ) -> i32 {
        let Some(readv) = self.readv else {
            return -libc::EOPNOTSUPP;
        };
        let Ok(count) = c_int::try_from(iov.len()) else {
            return -libc::EINVAL;
        };
        let mut completion = ptr::null_mut();
        let created = unsafe { (self.create)(arg, Some(callback), None, &mut completion) };
        if created != 0 {
            if !completion.is_null() {
                unsafe { (self.release)(completion) };
            }
            return created;
        }
        if completion.is_null() {
            return -libc::EIO;
        }
        let submitted = unsafe {
            readv(
                request.io,
                request.object,
                completion,
                iov.as_ptr(),
                count,
                request.offset,
            )
        };
        if submitted != 0 {
            unsafe { (self.release)(completion) };
        }
        submitted
    }

    /// Submit one object-local write on `io` with the SnapContext already
    /// selected on that ioctx. A successful submission gives the RADOS
    /// callback ownership of `arg`; a rejected submission invokes no callback.
    /// The provider may invoke the callback before this call returns.
    ///
    /// # Safety
    /// `io` and `object` stay valid through the submission; `data` stays
    /// valid and unchanged through the callback. `arg` points to the
    /// operation state consumed by that callback exactly once.
    #[cfg(feature = "experimental-write")]
    pub(crate) unsafe fn submit_write(
        self,
        io: *mut c_void,
        object: &std::ffi::CStr,
        data: &[&[u8]],
        offset: u64,
        arg: *mut c_void,
        callback: unsafe extern "C" fn(*mut c_void, *mut c_void),
    ) -> i32 {
        let mut completion = ptr::null_mut();
        let created = unsafe { (self.create)(arg, Some(callback), None, &mut completion) };
        if created != 0 {
            if !completion.is_null() {
                unsafe { (self.release)(completion) };
            }
            return created;
        }
        if completion.is_null() {
            return -libc::EIO;
        }
        let write = |bytes: &[u8]| unsafe {
            (self.write)(
                io,
                object.as_ptr(),
                completion,
                bytes.as_ptr().cast(),
                bytes.len(),
                offset,
            )
        };
        // One object write per call: a gather list goes to the provider's
        // vectored entry; a provider without one (not librustyrados) gets the
        // pieces joined first.
        let submitted = match (data, self.writev) {
            ([piece], _) => write(piece),
            (_, Some(writev)) => {
                let iov: Vec<libc::iovec> = data
                    .iter()
                    .map(|piece| libc::iovec {
                        iov_base: piece.as_ptr().cast_mut().cast(),
                        iov_len: piece.len(),
                    })
                    .collect();
                match c_int::try_from(iov.len()) {
                    Ok(count) => unsafe {
                        writev(io, object.as_ptr(), completion, iov.as_ptr(), count, offset)
                    },
                    Err(_) => -libc::EINVAL,
                }
            }
            (_, None) => write(&data.concat()),
        };
        if submitted != 0 {
            unsafe { (self.release)(completion) };
        }
        submitted
    }

    /// Submit a sparse object read with stable output ownership.
    /// # Safety
    /// `request`, `arg` and provider state remain valid through the callback;
    /// the caller retains the state separately until submission returns.
    #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
    pub(crate) unsafe fn submit_sparse(
        self,
        request: RadosAioReadRequest,
        sparse: &sparse_read::AsyncSparse,
        arg: *mut c_void,
        callback: unsafe extern "C" fn(*mut c_void, *mut c_void),
    ) -> i32 {
        let mut completion = ptr::null_mut();
        let created = unsafe { (self.create)(arg, Some(callback), None, &mut completion) };
        if created != 0 {
            if !completion.is_null() {
                unsafe { (self.release)(completion) };
            }
            return created;
        }
        if completion.is_null() {
            return -libc::EIO;
        }
        let submitted = unsafe { sparse.submit(request.io, request.object, completion, self.read) };
        if submitted != 0 {
            unsafe { (self.release)(completion) };
        }
        submitted
    }

    /// Read and release the RADOS completion from its callback.
    ///
    /// # Safety
    /// `completion` is the callback's live RADOS completion handle.
    pub(crate) unsafe fn take_result(self, completion: *mut c_void) -> i32 {
        let result = unsafe { (self.result)(completion) };
        unsafe { (self.release)(completion) };
        result
    }
}

#[derive(Clone, Copy)]
struct RadosFns {
    get_cluster: GetCluster,
    get_id: GetId,
    get_namespace: GetNamespace,
    #[cfg(feature = "experimental-write")]
    pool_list: PoolList,
    #[cfg(feature = "experimental-write")]
    pool_lookup: PoolLookup,
    create2: Create2,
    set_namespace: SetNamespace,
    destroy: Destroy,
    read: Read,
    stat: Stat,
    #[cfg(feature = "experimental-write")]
    write: Write,
    #[cfg(feature = "experimental-write")]
    set_write_context: SetWriteContext,
    #[cfg(feature = "experimental-write")]
    create_snapshot: unsafe extern "C" fn(*mut c_void, *mut u64) -> i32,
    #[cfg(feature = "experimental-write")]
    remove_snapshot: unsafe extern "C" fn(*mut c_void, u64) -> i32,
    snap_set_read: SnapSetRead,
    #[cfg(feature = "experimental-open")]
    list_lockers: ListLockers,
    #[cfg(feature = "experimental-write")]
    lock_exclusive: LockExclusive,
    #[cfg(feature = "experimental-write")]
    lock_shared: LockShared,
    #[cfg(feature = "experimental-write")]
    lock_unlock: LockUnlock,
    #[cfg(feature = "experimental-write")]
    notify: Notify,
    #[cfg(feature = "experimental-write")]
    notify_free: NotifyBufferFree,
    #[cfg(feature = "experimental-open")]
    conf_get: ConfGet,
    #[cfg(feature = "experimental-aio")]
    aio: RadosAioFns,
}

impl RadosFns {
    unsafe fn load(symbols: &Symbols) -> Result<Self, ContextError> {
        // Optional provider extension (our librados): run queued callbacks of
        // the calling thread's domain, so image callbacks can run on the
        // completing thread with reentrant waits still resolvable (adr 0629).
        #[cfg(feature = "experimental-aio")]
        crate::aio_completion::set_callback_op(
            unsafe {
                symbols.get::<crate::aio_completion::CallbackOp>(b"rustyrados_rt_callback_op\0")
            }
            .ok(),
        );
        Ok(Self {
            get_cluster: unsafe { symbols.get(b"rados_ioctx_get_cluster\0")? },
            get_id: unsafe { symbols.get(b"rados_ioctx_get_id\0")? },
            get_namespace: unsafe { symbols.get(b"rados_ioctx_get_namespace\0")? },
            #[cfg(feature = "experimental-write")]
            pool_list: unsafe { symbols.get(b"rados_pool_list\0")? },
            #[cfg(feature = "experimental-write")]
            pool_lookup: unsafe { symbols.get(b"rados_pool_lookup\0")? },
            create2: unsafe { symbols.get(b"rados_ioctx_create2\0")? },
            set_namespace: unsafe { symbols.get(b"rados_ioctx_set_namespace\0")? },
            destroy: unsafe { symbols.get(b"rados_ioctx_destroy\0")? },
            read: unsafe { symbols.get(b"rados_read\0")? },
            stat: unsafe { symbols.get(b"rados_stat\0")? },
            #[cfg(feature = "experimental-write")]
            write: unsafe { symbols.get(b"rados_write\0")? },
            #[cfg(feature = "experimental-write")]
            set_write_context: unsafe {
                symbols.get(b"rados_ioctx_selfmanaged_snap_set_write_ctx\0")?
            },
            #[cfg(feature = "experimental-write")]
            create_snapshot: unsafe { symbols.get(b"rados_ioctx_selfmanaged_snap_create\0")? },
            #[cfg(feature = "experimental-write")]
            remove_snapshot: unsafe { symbols.get(b"rados_ioctx_selfmanaged_snap_remove\0")? },
            snap_set_read: unsafe { symbols.get(b"rados_ioctx_snap_set_read\0")? },
            #[cfg(feature = "experimental-open")]
            list_lockers: unsafe { symbols.get(b"rados_list_lockers\0")? },
            #[cfg(feature = "experimental-write")]
            lock_exclusive: unsafe { symbols.get(b"rados_lock_exclusive\0")? },
            #[cfg(feature = "experimental-write")]
            lock_shared: unsafe { symbols.get(b"rados_lock_shared\0")? },
            #[cfg(feature = "experimental-write")]
            lock_unlock: unsafe { symbols.get(b"rados_unlock\0")? },
            #[cfg(feature = "experimental-write")]
            notify: unsafe { symbols.get(b"rados_notify2\0")? },
            #[cfg(feature = "experimental-write")]
            notify_free: unsafe { symbols.get(b"rados_buffer_free\0")? },
            #[cfg(feature = "experimental-open")]
            conf_get: unsafe { symbols.get(b"rados_conf_get\0")? },
            #[cfg(feature = "experimental-aio")]
            aio: RadosAioFns {
                create: unsafe { symbols.get(b"rados_aio_create_completion\0")? },
                read: unsafe { symbols.get(b"rados_aio_read\0")? },
                #[cfg(feature = "experimental-write")]
                write: unsafe { symbols.get(b"rados_aio_write\0")? },
                #[cfg(feature = "experimental-write")]
                writev: unsafe { symbols.get(b"rustyrados_aio_writev\0") }.ok(),
                readv: unsafe { symbols.get(b"rustyrados_aio_readv\0") }.ok(),
                result: unsafe { symbols.get(b"rados_aio_get_return_value\0")? },
                release: unsafe { symbols.get(b"rados_aio_release\0")? },
            },
        })
    }
}

/// One C `char` as an unsigned byte, for both `c_char` layouts (i8 on
/// x86_64, u8 on aarch64): `to_ne_bytes` keeps the value without a cast the
/// platform-dependent lint would reject. The write feature uses it directly;
/// the open feature only reaches it through the Linux-gnu watcher query.
#[cfg(any(
    feature = "experimental-write",
    all(
        feature = "experimental-open",
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "64"
    )
))]
pub(crate) const fn c_char_as_u8(value: std::ffi::c_char) -> u8 {
    value.to_ne_bytes()[0]
}

/// Failure to resolve or duplicate an opaque librados context.
#[derive(Debug)]
pub enum ContextError {
    /// The process does not export a required librados entry point.
    MissingSymbol(String),
    InvalidInput,
    InvalidNamespace,
    Allocation,
    Remote(i32),
}

impl std::fmt::Display for ContextError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingSymbol(name) => {
                write!(
                    f,
                    "the process does not export the librados entry point {name}"
                )
            }
            Self::InvalidInput => f.write_str("invalid librados ioctx input"),
            Self::InvalidNamespace => f.write_str("invalid librados ioctx namespace"),
            Self::Allocation => f.write_str("could not allocate librados ioctx namespace"),
            Self::Remote(error) => write!(f, "librados ioctx error {error}"),
        }
    }
}

impl std::error::Error for ContextError {}

impl From<rados_provider::MissingSymbol> for ContextError {
    fn from(missing: rados_provider::MissingSymbol) -> Self {
        Self::MissingSymbol(missing.name)
    }
}

fn read_namespace(fns: RadosFns, input: *mut c_void) -> Result<Vec<u8>, ContextError> {
    let mut capacity = 1usize;
    // One buffer: an ERANGE retry only doubles the requested capacity.
    let mut namespace = Vec::new();
    loop {
        let cap = u32::try_from(capacity).map_err(|_| ContextError::InvalidNamespace)?;
        namespace.clear();
        namespace
            .try_reserve_exact(capacity)
            .map_err(|_| ContextError::Allocation)?;
        namespace.resize(capacity, 0);
        let length = unsafe { (fns.get_namespace)(input, namespace.as_mut_ptr().cast(), cap) };
        if length == -libc::ERANGE {
            capacity = capacity
                .checked_mul(2)
                .filter(|next| *next <= u32::MAX as usize)
                .ok_or(ContextError::InvalidNamespace)?;
            continue;
        }
        if length < 0 {
            return Err(ContextError::Remote(length));
        }
        let length = usize::try_from(length).map_err(|_| ContextError::InvalidNamespace)?;
        if length >= capacity || namespace[length] != 0 || namespace[..length].contains(&0) {
            return Err(ContextError::InvalidNamespace);
        }
        namespace.truncate(length);
        return Ok(namespace);
    }
}

/// Normalize a missing provider entry point to the public unsupported-provider
/// status before the shared context errno mapper sees it.
fn provider_unavailable(error: ContextError) -> ContextError {
    match error {
        ContextError::MissingSymbol(name) => {
            diag!("WARNING librados entry point unavailable: {name}");
            ContextError::Remote(-libc::ENOSYS)
        }
        other => other,
    }
}

/// Query one object through the public `rados_stat` ABI.
unsafe fn object_exists(stat: Stat, io: *mut c_void, object: &CStr) -> i32 {
    let mut size = 0u64;
    let mut mtime: libc::time_t = 0;
    unsafe { stat(io, object.as_ptr(), &mut size, &mut mtime) }
}

struct ContextOwner {
    fns: RadosFns,
    metadata: *mut c_void,
    data: *mut c_void,
    pool: i64,
    data_pool: i64,
    namespace: Vec<u8>,
}

impl ContextOwner {
    /// Duplicate pool and namespace without interpreting the input handle.
    /// The provider library must own `input` and keep it live during this call.
    unsafe fn duplicate(fns: RadosFns, input: *mut c_void) -> Result<Self, ContextError> {
        if input.is_null() {
            return Err(ContextError::InvalidInput);
        }
        let cluster = unsafe { (fns.get_cluster)(input) };
        let pool = unsafe { (fns.get_id)(input) };
        if cluster.is_null() || pool < 0 {
            return Err(ContextError::InvalidInput);
        }
        let namespace = read_namespace(fns, input)?;
        unsafe { Self::at_pool(fns, cluster, pool, &namespace) }
    }

    /// Create two private contexts at an already validated pool/namespace.
    unsafe fn at_pool(
        fns: RadosFns,
        cluster: *mut c_void,
        pool: i64,
        namespace: &[u8],
    ) -> Result<Self, ContextError> {
        if cluster.is_null() || pool < 0 {
            return Err(ContextError::InvalidInput);
        }
        let namespace_c = CString::new(namespace).map_err(|_| ContextError::InvalidNamespace)?;
        let mut owner = Self {
            fns,
            metadata: ptr::null_mut(),
            data: ptr::null_mut(),
            pool,
            data_pool: pool,
            namespace: namespace.to_vec(),
        };
        for slot in [&mut owner.metadata, &mut owner.data] {
            let status = unsafe { (fns.create2)(cluster, pool, slot) };
            if status < 0 {
                return Err(ContextError::Remote(status));
            }
            if status != 0 || slot.is_null() {
                return Err(ContextError::InvalidInput);
            }
            unsafe { (fns.set_namespace)(*slot, namespace_c.as_ptr()) };
        }
        Ok(owner)
    }

    /// Switch only the private data ioctx after the header selects its pool.
    /// The old context remains owned on every failed creation path.
    fn bind_data_pool(&mut self, pool: i64) -> Result<(), ContextError> {
        if pool < 0 {
            return Err(ContextError::InvalidInput);
        }
        if pool == self.data_pool && !self.data.is_null() {
            return Ok(());
        }
        let namespace =
            CString::new(self.namespace.as_slice()).map_err(|_| ContextError::InvalidNamespace)?;
        let cluster = unsafe { (self.fns.get_cluster)(self.metadata) };
        if cluster.is_null() {
            return Err(ContextError::InvalidInput);
        }
        let mut replacement = ptr::null_mut();
        let status = unsafe { (self.fns.create2)(cluster, pool, &mut replacement) };
        if status != 0 || replacement.is_null() {
            if !replacement.is_null() {
                unsafe { (self.fns.destroy)(replacement) };
            }
            return if status < 0 {
                Err(ContextError::Remote(status))
            } else {
                Err(ContextError::InvalidInput)
            };
        }
        unsafe { (self.fns.set_namespace)(replacement, namespace.as_ptr()) };
        let previous = std::mem::replace(&mut self.data, replacement);
        self.data_pool = pool;
        if !previous.is_null() {
            unsafe { (self.fns.destroy)(previous) };
        }
        Ok(())
    }

    /// Lifecycle open tolerates only an absent configured DATA pool. Discard
    /// the initial metadata-pool clone rather than exposing it as image DATA.
    #[cfg(feature = "experimental-write")]
    fn bind_lifecycle_data_pool(&mut self, pool: i64) -> Result<(), ContextError> {
        match self.bind_data_pool(pool) {
            Err(ContextError::Remote(status)) if status == -libc::ENOENT => {
                let previous = std::mem::replace(&mut self.data, ptr::null_mut());
                if !previous.is_null() {
                    unsafe { (self.fns.destroy)(previous) };
                }
                self.data_pool = pool;
                Ok(())
            }
            result => result,
        }
    }
}

impl Drop for ContextOwner {
    fn drop(&mut self) {
        for context in [self.data, self.metadata] {
            if !context.is_null() {
                unsafe { (self.fns.destroy)(context) };
            }
        }
    }
}

/// Two independently owned ioctxs from the same loaded librados instance.
/// Metadata calls use one serialized context; concurrent data I/O uses the
/// other. The dynamic library remains loaded until both contexts are dropped.
pub struct RadosContextPair {
    owner: ContextOwner,
    read_fns: class_read::ReadFns,
    symbols: Symbols,
    #[cfg(all(
        feature = "experimental-open",
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "64"
    ))]
    sparse_provider: std::sync::Arc<std::sync::OnceLock<Result<sparse_read::SparseProvider, i32>>>,
}

impl std::fmt::Debug for RadosContextPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RadosContextPair").finish_non_exhaustive()
    }
}

impl RadosContextPair {
    /// Duplicate one live ioctx of the consumer's librados instance.
    ///
    /// The entry points are resolved in the global scope of the process, so
    /// they belong to the instance that owns `input`.
    ///
    /// # Safety
    /// `input` must be a live ioctx created by the librados instance of the
    /// process. The caller must keep it live until this function returns and
    /// must keep that instance loaded while this context lives. A foreign or
    /// stale pointer cannot be validated by the C ABI.
    pub unsafe fn duplicate_from(input: *mut c_void) -> Result<Self, ContextError> {
        let symbols = Symbols;
        let fns = unsafe { RadosFns::load(&symbols) }.map_err(provider_unavailable)?;
        let read_fns =
            unsafe { class_read::ReadFns::load(&symbols) }.map_err(provider_unavailable)?;
        let owner = unsafe { ContextOwner::duplicate(fns, input) }?;
        Ok(Self {
            owner,
            read_fns,
            symbols,
            #[cfg(all(
                feature = "experimental-open",
                target_os = "linux",
                target_env = "gnu",
                target_pointer_width = "64"
            ))]
            sparse_provider: std::sync::Arc::default(),
        })
    }

    /// Wrap one freshly created owner with this pair's entry points and
    /// provider-scoped capability.
    fn with_owner(&self, owner: ContextOwner) -> Self {
        Self {
            owner,
            read_fns: self.read_fns,
            symbols: self.symbols,
            #[cfg(all(
                feature = "experimental-open",
                target_os = "linux",
                target_env = "gnu",
                target_pointer_width = "64"
            ))]
            sparse_provider: std::sync::Arc::clone(&self.sparse_provider),
        }
    }

    /// Create an owned metadata/data pair for a decoded parent identity.
    pub fn for_parent(&self, parent: &ParentSpec) -> Result<Self, ContextError> {
        let cluster = unsafe { (self.owner.fns.get_cluster)(self.owner.metadata) };
        let owner = unsafe {
            ContextOwner::at_pool(self.owner.fns, cluster, parent.pool, &parent.namespace)
        }?;
        Ok(self.with_owner(owner))
    }

    /// Create an owned metadata/data pair for an arbitrary pool namespace.
    pub fn for_pool_namespace(&self, pool: i64, namespace: &[u8]) -> Result<Self, ContextError> {
        if namespace.contains(&0) {
            return Err(ContextError::InvalidNamespace);
        }
        let cluster = unsafe { (self.owner.fns.get_cluster)(self.owner.metadata) };
        let owner = unsafe { ContextOwner::at_pool(self.owner.fns, cluster, pool, namespace) }?;
        Ok(self.with_owner(owner))
    }

    /// Duplicate this image's metadata pool and namespace for an independent
    /// metadata request without mutating the image's read or write ioctx.
    pub fn duplicate_metadata_pair(&self) -> Result<Self, ContextError> {
        let cluster = unsafe { (self.owner.fns.get_cluster)(self.owner.metadata) };
        let owner = unsafe {
            ContextOwner::at_pool(
                self.owner.fns,
                cluster,
                self.owner.pool,
                &self.owner.namespace,
            )
        }?;
        Ok(self.with_owner(owner))
    }

    /// Duplicate this image's metadata and data pools for an independent write
    /// request without mutating the image's read or write ioctx. The data
    /// ioctx follows the image's resolved data pool.
    pub fn duplicate_write_pair(&self) -> Result<Self, ContextError> {
        let cluster = unsafe { (self.owner.fns.get_cluster)(self.owner.metadata) };
        let mut owner = unsafe {
            ContextOwner::at_pool(
                self.owner.fns,
                cluster,
                self.owner.pool,
                &self.owner.namespace,
            )
        }?;
        owner.bind_data_pool(self.owner.data_pool)?;
        Ok(self.with_owner(owner))
    }

    /// Metadata pool/namespace of this owned image context.
    pub fn metadata_location(&self) -> (i64, &[u8]) {
        (self.owner.pool, &self.owner.namespace)
    }

    /// Opaque metadata ioctx. Serialize its operations and version reads.
    pub fn metadata_handle(&self) -> *mut c_void {
        self.owner.metadata
    }

    /// The cluster handle behind this context's metadata ioctx.
    #[cfg(feature = "experimental-open")]
    pub(crate) fn config_cluster(&self) -> *mut c_void {
        unsafe { (self.owner.fns.get_cluster)(self.owner.metadata) }
    }

    /// The consumer's `rados_conf_get` entry point for effective local config.
    #[cfg(feature = "experimental-open")]
    pub(crate) fn conf_get(&self) -> ConfGet {
        self.owner.fns.conf_get
    }

    /// Opaque data ioctx. Retain the pair while accepted I/O remains pending.
    pub fn data_handle(&self) -> *mut c_void {
        self.owner.data
    }

    /// Pinned public asynchronous read ABI from the same loaded librados.
    #[cfg(feature = "experimental-aio")]
    pub(crate) fn aio_fns(&self) -> RadosAioFns {
        self.owner.fns.aio
    }

    /// Effective pool ID of the private data ioctx after header binding.
    pub fn data_pool_id(&self) -> i64 {
        self.owner.data_pool
    }

    /// Allocate a self-managed snapshot ID in the selected data pool.
    #[cfg(feature = "experimental-write")]
    pub fn allocate_data_snapshot(&self) -> Result<u64, i32> {
        let mut id = 0;
        let status = unsafe { (self.owner.fns.create_snapshot)(self.owner.data, &mut id) };
        if status != 0 {
            return Err(status);
        }
        if id == 0 || id >= u64::MAX - 1 {
            return Err(-libc::EIO);
        }
        Ok(id)
    }

    /// Release one self-managed data-pool snapshot ID.
    #[cfg(feature = "experimental-write")]
    pub fn release_data_snapshot(&self, id: u64) -> i32 {
        unsafe { (self.owner.fns.remove_snapshot)(self.owner.data, id) }
    }

    /// Select one immutable snapshot for future reads on the private data ioctx.
    pub fn select_data_snapshot(&self, snapshot_id: u64) {
        unsafe { (self.owner.fns.snap_set_read)(self.owner.data, snapshot_id) };
    }

    /// Take an exclusive RBD lock on the image head object.
    ///
    /// # Safety
    /// `object` and `cookie` must be NUL-terminated and live for the call.
    #[cfg(feature = "experimental-write")]
    pub fn lock_exclusive(&self, object: &CStr, cookie: &CStr) -> i32 {
        unsafe {
            (self.owner.fns.lock_exclusive)(
                self.owner.metadata,
                object.as_ptr(),
                c"rbd_lock".as_ptr(),
                cookie.as_ptr(),
                c"".as_ptr(),
                ptr::null(),
                0,
            )
        }
    }

    /// Take a shared RBD lock on the image head object.
    ///
    /// # Safety
    /// `object`, `cookie`, and `tag` must be NUL-terminated and live for the call.
    #[cfg(feature = "experimental-write")]
    pub fn lock_shared(&self, object: &CStr, cookie: &CStr, tag: &CStr) -> i32 {
        unsafe {
            (self.owner.fns.lock_shared)(
                self.owner.metadata,
                object.as_ptr(),
                c"rbd_lock".as_ptr(),
                cookie.as_ptr(),
                tag.as_ptr(),
                c"".as_ptr(),
                ptr::null(),
                0,
            )
        }
    }

    /// Release an RBD lock on the image head object.
    ///
    /// # Safety
    /// `object` and `cookie` must be NUL-terminated and live for the call.
    #[cfg(feature = "experimental-write")]
    pub fn unlock(&self, object: &CStr, cookie: &CStr) -> i32 {
        unsafe {
            (self.owner.fns.lock_unlock)(
                self.owner.metadata,
                object.as_ptr(),
                c"rbd_lock".as_ptr(),
                cookie.as_ptr(),
            )
        }
    }

    /// List the current RBD lockers on the image head object, returning the
    /// owned client, cookie, and address strings plus the exclusive flag and
    /// tag.
    #[cfg(feature = "experimental-open")]
    pub(crate) fn list_lockers(&self, object: &CStr) -> Result<ListedLockers, i32> {
        let mut exclusive = 0i32;
        let mut tag_len = 0usize;
        let mut clients_len = 0usize;
        let mut cookies_len = 0usize;
        let mut addrs_len = 0usize;
        let first = unsafe {
            (self.owner.fns.list_lockers)(
                self.owner.metadata,
                object.as_ptr(),
                c"rbd_lock".as_ptr(),
                &mut exclusive,
                ptr::null_mut(),
                &mut tag_len,
                ptr::null_mut(),
                &mut clients_len,
                ptr::null_mut(),
                &mut cookies_len,
                ptr::null_mut(),
                &mut addrs_len,
            )
        };
        if first < 0 && first != -(libc::ERANGE as isize) {
            return Err(first as i32);
        }
        let mut tag = vec![0u8; tag_len];
        let mut clients = vec![0u8; clients_len];
        let mut cookies = vec![0u8; cookies_len];
        let mut addrs = vec![0u8; addrs_len];
        let second = unsafe {
            (self.owner.fns.list_lockers)(
                self.owner.metadata,
                object.as_ptr(),
                c"rbd_lock".as_ptr(),
                &mut exclusive,
                tag.as_mut_ptr().cast(),
                &mut tag_len,
                clients.as_mut_ptr().cast(),
                &mut clients_len,
                cookies.as_mut_ptr().cast(),
                &mut cookies_len,
                addrs.as_mut_ptr().cast(),
                &mut addrs_len,
            )
        };
        if second < 0 {
            return Err(second as i32);
        }
        Ok(ListedLockers {
            exclusive,
            tag: tag[..tag_len.saturating_sub(1)].to_vec(),
            clients: split_nul(&clients),
            cookies: split_nul(&cookies),
            addrs: split_nul(&addrs).into_iter().map(legacy_addr).collect(),
        })
    }

    /// Read one object-local segment into a writable caller buffer.
    ///
    /// # Safety
    /// `object` must be NUL-terminated and `buffer` must be writable for
    /// `length` bytes. The image owner keeps this context live until return.
    pub unsafe fn read_data_object(
        &self,
        object: *const c_char,
        buffer: *mut c_char,
        length: usize,
        offset: u64,
    ) -> i32 {
        unsafe { (self.owner.fns.read)(self.owner.data, object, buffer, length, offset) }
    }

    /// Read one bounded range from an object in the selected data pool.
    pub fn read_data_object_at(
        &self,
        object: &CStr,
        buffer: &mut [u8],
        offset: u64,
    ) -> Result<usize, i32> {
        Self::read_data_object_range(buffer, offset, |buffer, offset| unsafe {
            self.read_data_object(
                object.as_ptr(),
                buffer.as_mut_ptr().cast::<c_char>(),
                buffer.len(),
                offset,
            )
        })
    }

    /// Read and verify the records in one bounded journal data object.
    pub fn read_journal_object_records(
        &self,
        object: &CStr,
        object_number: u64,
        max_length: u64,
    ) -> Result<Vec<JournalObjectRecord>, i32> {
        self.read_journal_object_records_from(object, object_number, 0, max_length)
    }

    /// Read journal records at or after one persisted object offset.
    pub fn read_journal_object_records_from(
        &self,
        object: &CStr,
        object_number: u64,
        start_offset: u64,
        max_length: u64,
    ) -> Result<Vec<JournalObjectRecord>, i32> {
        read_journal_object_records(max_length, object_number, start_offset, |buffer, offset| {
            self.read_data_object_at(object, buffer, offset)
                .map_or_else(
                    |status| status,
                    |received| i32::try_from(received).unwrap_or(-libc::EIO),
                )
        })
    }

    /// Validate one range reply from the public `rados_read` ABI.
    fn read_data_object_range(
        buffer: &mut [u8],
        offset: u64,
        read: impl FnOnce(&mut [u8], u64) -> i32,
    ) -> Result<usize, i32> {
        if buffer.is_empty() || buffer.len() > i32::MAX as usize {
            return Err(-libc::EINVAL);
        }
        let result = read(buffer, offset);
        if result < 0 {
            return Err(result);
        }
        let received = usize::try_from(result).map_err(|_| -libc::EIO)?;
        if received > buffer.len() {
            return Err(-libc::EIO);
        }
        Ok(received)
    }

    /// Read one data object up to its caller-supplied protocol limit.
    ///
    /// Reads are chunked so a journal object does not require a size stat or
    /// one unbounded allocation. A short read establishes EOF; reaching the
    /// limit is accepted only after a one-byte EOF probe.
    pub fn read_data_object_to_end(&self, object: &CStr, max_length: u64) -> Result<Vec<u8>, i32> {
        read_data_object_bounded(max_length, |buffer, offset| {
            self.read_data_object_at(object, buffer, offset)
                .map_or_else(
                    |status| status,
                    |received| i32::try_from(received).unwrap_or(-libc::EIO),
                )
        })
    }

    /// Read one metadata-namespace object's data up to `max_length` (chunked,
    /// EOF probe at the limit like [`Self::read_data_object_to_end`]).
    #[cfg(feature = "experimental-open")]
    pub(crate) fn read_metadata_object_to_end(
        &self,
        object: &CStr,
        max_length: u64,
    ) -> Result<Vec<u8>, i32> {
        read_data_object_bounded(max_length, |buffer, offset| {
            Self::read_data_object_range(buffer, offset, |buffer, offset| unsafe {
                (self.owner.fns.read)(
                    self.owner.metadata,
                    object.as_ptr(),
                    buffer.as_mut_ptr().cast::<c_char>(),
                    buffer.len(),
                    offset,
                )
            })
            .map_or_else(
                |status| status,
                |received| i32::try_from(received).unwrap_or(-libc::EIO),
            )
        })
    }

    /// Read provider allocation metadata and its packed bytes for one object.
    #[cfg(all(
        feature = "experimental-open",
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "64"
    ))]
    pub(crate) fn read_sparse_data_object(
        &self,
        object: &CStr,
        length: usize,
        offset: u64,
    ) -> Result<sparse_read::SparseReply, i32> {
        self.read_sparse_object_on(self.owner.data, object, length, offset)
    }

    #[cfg(all(
        feature = "experimental-open",
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "64"
    ))]
    pub(crate) fn read_sparse_object_on(
        &self,
        io: *mut c_void,
        object: &CStr,
        length: usize,
        offset: u64,
    ) -> Result<sparse_read::SparseReply, i32> {
        let provider = self
            .sparse_provider
            .get_or_init(sparse_read::SparseProvider::new);
        provider
            .as_ref()
            .map_err(|status| *status)?
            .query(io, object, offset, length)
    }

    /// Allocate stable outputs for one provider's asynchronous sparse read.
    #[cfg(all(
        feature = "experimental-aio",
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "64"
    ))]
    pub(crate) fn prepare_sparse_read(
        &self,
        io: *mut c_void,
        object: &CStr,
        offset: u64,
        length: usize,
    ) -> Result<std::sync::Arc<sparse_read::AsyncSparse>, i32> {
        sparse_read::AsyncSparse::prepare(self.sparse_provider.clone(), io, object, offset, length)
    }

    /// Whether one data-pool object exists: zero when present, `-ENOENT` when
    /// absent, or another negative errno on failure.
    ///
    /// # Safety
    /// `object` must be NUL-terminated and live for the call. The image owner
    /// keeps this context live until return.
    pub unsafe fn data_object_exists(&self, object: &CStr) -> i32 {
        unsafe { object_exists(self.owner.fns.stat, self.owner.data, object) }
    }

    /// Probe an outer CREATE name in the caller's metadata namespace.
    #[cfg(feature = "experimental-open")]
    pub(crate) fn metadata_object_exists(&self, object: &CStr) -> i32 {
        unsafe { object_exists(self.owner.fns.stat, self.owner.metadata, object) }
    }

    /// Whether `<name>.rbd` exists: the one format-1 detection shared by the
    /// v1 removal/rename steps (WP-5 S8) and the migration source (WP-7). A
    /// stat error other than `-ENOENT` is returned; it never turns into
    /// "absent".
    #[cfg(feature = "experimental-open")]
    pub(crate) fn legacy_header_present(&self, name: &[u8]) -> Result<bool, c_int> {
        let mut object = name.to_vec();
        object.extend_from_slice(b".rbd");
        let object = CString::new(object).map_err(|_| -libc::EINVAL)?;
        match self.metadata_object_exists(&object) {
            0 => Ok(true),
            status if status == -libc::ENOENT => Ok(false),
            status => Err(status),
        }
    }

    /// Bind the private data ioctx to the pool encoded in this header.
    pub fn bind_data_pool_for_header(&mut self, header: &ImageHeader) -> Result<(), ContextError> {
        let pool = header
            .data_pool(self.owner.pool)
            .map_err(|_| ContextError::InvalidInput)?;
        self.owner.bind_data_pool(pool)
    }

    /// Only lifecycle contexts may retain an invalid DATA handle after ENOENT.
    /// They must never submit DATA operations through this pair.
    #[cfg(feature = "experimental-write")]
    pub(crate) fn bind_lifecycle_data_pool(
        &mut self,
        header: &ImageHeader,
    ) -> Result<(), ContextError> {
        let pool = header
            .data_pool(self.owner.pool)
            .map_err(|_| ContextError::InvalidInput)?;
        self.owner.bind_lifecycle_data_pool(pool)
    }
}

const DATA_OBJECT_READ_CHUNK: usize = 64 * 1024;

fn read_journal_object_records(
    max_length: u64,
    object_number: u64,
    start_offset: u64,
    mut read: impl FnMut(&mut [u8], u64) -> i32,
) -> Result<Vec<JournalObjectRecord>, i32> {
    let max_length = usize::try_from(max_length).map_err(|_| -libc::EOVERFLOW)?;
    let start_offset = usize::try_from(start_offset).map_err(|_| -libc::EOVERFLOW)?;
    if max_length == 0 || start_offset > max_length {
        return Err(-libc::EINVAL);
    }
    let chunk_length = max_length
        .saturating_sub(start_offset)
        .min(DATA_OBJECT_READ_CHUNK);
    let chunk_length = chunk_length.max(1);
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(chunk_length)
        .map_err(|_| -libc::ENOMEM)?;
    buffer.resize(chunk_length, 0);
    let mut stream = JournalObjectStream::new(
        object_number,
        u64::try_from(start_offset).map_err(|_| -libc::EOVERFLOW)?,
        max_length.max(DATA_OBJECT_READ_CHUNK),
    )
    .map_err(journal_stream_errno)?;
    let mut records = Vec::new();

    loop {
        let offset = stream.read_offset();
        let remaining = max_length
            .checked_sub(usize::try_from(offset).map_err(|_| -libc::EOVERFLOW)?)
            .ok_or(-libc::EOVERFLOW)?;
        if remaining == 0 {
            let mut probe = [0u8; 1];
            match read(&mut probe, offset) {
                0 => {
                    let emitted = stream.push(&[], true).map_err(journal_stream_errno)?;
                    records
                        .try_reserve(emitted.len())
                        .map_err(|_| -libc::ENOMEM)?;
                    records.extend(emitted);
                    return Ok(records);
                }
                result if result < 0 => return Err(result),
                _ => return Err(-libc::EOVERFLOW),
            }
        }

        let requested = remaining.min(buffer.len());
        let result = read(&mut buffer[..requested], offset);
        if result < 0 {
            return Err(result);
        }
        let received = usize::try_from(result).map_err(|_| -libc::EIO)?;
        if received > requested {
            return Err(-libc::EIO);
        }
        let eof = received < requested;
        let emitted = stream
            .push(&buffer[..received], eof)
            .map_err(journal_stream_errno)?;
        records
            .try_reserve(emitted.len())
            .map_err(|_| -libc::ENOMEM)?;
        records.extend(emitted);
        if eof {
            return Ok(records);
        }
    }
}

fn journal_stream_errno(error: denc::Error) -> i32 {
    match error {
        denc::Error::NoSpace => -libc::ENOMEM,
        denc::Error::TooLong => -libc::EOVERFLOW,
        _ => -libc::EBADMSG,
    }
}

fn read_data_object_bounded(
    max_length: u64,
    mut read: impl FnMut(&mut [u8], u64) -> i32,
) -> Result<Vec<u8>, i32> {
    let max_length = usize::try_from(max_length).map_err(|_| -libc::EOVERFLOW)?;
    if max_length == 0 {
        return Err(-libc::EINVAL);
    }
    let mut output = Vec::new();
    let mut chunk = Vec::new();
    chunk
        .try_reserve_exact(DATA_OBJECT_READ_CHUNK)
        .map_err(|_| -libc::ENOMEM)?;
    chunk.resize(DATA_OBJECT_READ_CHUNK, 0);

    while output.len() < max_length {
        let requested = (max_length - output.len()).min(chunk.len());
        let offset = u64::try_from(output.len()).map_err(|_| -libc::EOVERFLOW)?;
        let result = read(&mut chunk[..requested], offset);
        if result < 0 {
            return Err(result);
        }
        let received = usize::try_from(result).map_err(|_| -libc::EIO)?;
        if received > requested {
            return Err(-libc::EIO);
        }
        output.try_reserve(received).map_err(|_| -libc::ENOMEM)?;
        output.extend_from_slice(&chunk[..received]);
        if received < requested {
            return Ok(output);
        }
    }

    let mut probe = [0u8; 1];
    match read(
        &mut probe,
        u64::try_from(max_length).map_err(|_| -libc::EOVERFLOW)?,
    ) {
        0 => Ok(output),
        result if result < 0 => Err(result),
        _ => Err(-libc::EOVERFLOW),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::Cell,
        sync::atomic::{AtomicUsize, Ordering},
    };

    #[cfg(feature = "experimental-open")]
    #[test]
    fn locker_addresses_drop_the_msgr_type_prefix() {
        assert_eq!(legacy_addr(b"v1:10.0.0.2:0/77".to_vec()), b"10.0.0.2:0/77");
        assert_eq!(legacy_addr(b"v2:[::1]:0/5".to_vec()), b"[::1]:0/5");
        assert_eq!(legacy_addr(b"10.0.0.2:0/77".to_vec()), b"10.0.0.2:0/77");
    }

    thread_local! {
        /// Per-test provider bookkeeping. `fns()` below is shared with the
        /// sibling test modules (`class_read`, `legacy_*`, `migration_parent`)
        /// and they drop their contexts through this same `destroy`, so a
        /// module-level counter also counts their drops: a test asserting an
        /// exact `before + n` would race every parallel test that drops a
        /// context. Each test's provider calls and drops run on the test's own
        /// thread, so a thread-local counter isolates them. (The other
        /// counters below have exactly one user each and are not shared.)
        static DESTROYS: Cell<usize> = const { Cell::new(0) };
    }
    static FAIL_CREATES: AtomicUsize = AtomicUsize::new(0);
    static FAIL_DESTROYS: AtomicUsize = AtomicUsize::new(0);
    static BIND_DESTROYS: AtomicUsize = AtomicUsize::new(0);
    static PARENT_DESTROYS: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "C" fn get_cluster(_: *mut c_void) -> *mut c_void {
        ptr::dangling_mut::<u8>().cast()
    }
    unsafe extern "C" fn get_id(_: *mut c_void) -> i64 {
        7
    }
    unsafe extern "C" fn get_namespace(_: *mut c_void, out: *mut c_char, cap: u32) -> i32 {
        if cap < 3 {
            return -34;
        }
        unsafe { ptr::copy_nonoverlapping(c"ns".as_ptr(), out, 3) };
        2
    }
    unsafe extern "C" fn get_long_namespace(_: *mut c_void, out: *mut c_char, cap: u32) -> i32 {
        if cap <= 257 {
            return -libc::ERANGE;
        }
        unsafe {
            ptr::write_bytes(out.cast::<u8>(), b'n', 257);
            out.add(257).write(0);
        }
        257
    }
    unsafe extern "C" fn create2(_: *mut c_void, pool: i64, out: *mut *mut c_void) -> i32 {
        assert_eq!(pool, 7);
        unsafe { out.write(Box::into_raw(Box::new(0u8)).cast()) };
        0
    }
    unsafe extern "C" fn set_namespace(_: *mut c_void, name: *const c_char) {
        // The image namespace, or the metadata pool's default namespace when
        // the pool `rbd_info` overrides are read.
        assert!(matches!(
            unsafe { std::ffi::CStr::from_ptr(name) }.to_bytes(),
            b"ns" | b""
        ));
    }
    unsafe extern "C" fn destroy(context: *mut c_void) {
        unsafe { drop(Box::from_raw(context.cast::<u8>())) };
        DESTROYS.with(|destroys| destroys.set(destroys.get() + 1));
    }
    unsafe extern "C" fn read(
        _: *mut c_void,
        _: *const c_char,
        _: *mut c_char,
        _: usize,
        _: u64,
    ) -> i32 {
        -1
    }
    unsafe extern "C" fn stat_test(
        _: *mut c_void,
        object: *const c_char,
        size: *mut u64,
        mtime: *mut libc::time_t,
    ) -> i32 {
        let object = unsafe { CStr::from_ptr(object) }.to_bytes();
        if object == b"present" {
            unsafe { size.write(1) };
            unsafe { mtime.write(0) };
            0
        } else {
            -libc::ENOENT
        }
    }
    #[cfg(feature = "experimental-write")]
    unsafe extern "C" fn write(
        _: *mut c_void,
        _: *const c_char,
        _: *const c_char,
        _: usize,
        _: u64,
    ) -> i32 {
        -libc::ENOSYS
    }
    #[cfg(feature = "experimental-write")]
    unsafe extern "C" fn set_write_context(_: *mut c_void, _: u64, _: *mut u64, _: i32) -> i32 {
        -libc::ENOSYS
    }
    unsafe extern "C" fn snap_set_read(_: *mut c_void, _: u64) {}
    #[cfg(feature = "experimental-open")]
    unsafe extern "C" fn list_lockers_test(
        _: *mut c_void,
        _: *const c_char,
        _: *const c_char,
        _: *mut i32,
        _: *mut c_char,
        _: *mut usize,
        _: *mut c_char,
        _: *mut usize,
        _: *mut c_char,
        _: *mut usize,
        _: *mut c_char,
        _: *mut usize,
    ) -> isize {
        -(libc::ENOSYS as isize)
    }
    unsafe extern "C" fn create_then_fail(
        cluster: *mut c_void,
        pool: i64,
        out: *mut *mut c_void,
    ) -> i32 {
        if FAIL_CREATES.fetch_add(1, Ordering::SeqCst) == 1 {
            return -5;
        }
        unsafe { create2(cluster, pool, out) }
    }
    unsafe extern "C" fn destroy_failure(context: *mut c_void) {
        unsafe { drop(Box::from_raw(context.cast::<u8>())) };
        FAIL_DESTROYS.fetch_add(1, Ordering::SeqCst);
    }
    #[cfg(feature = "experimental-aio")]
    unsafe extern "C" fn aio_create_test(
        _: *mut c_void,
        _: AioCallback,
        _: AioCallback,
        _: *mut *mut c_void,
    ) -> i32 {
        -libc::ENOSYS
    }
    #[cfg(feature = "experimental-aio")]
    unsafe extern "C" fn aio_read_test(
        _: *mut c_void,
        _: *const c_char,
        _: *mut c_void,
        _: *mut c_char,
        _: usize,
        _: u64,
    ) -> i32 {
        -libc::ENOSYS
    }
    #[cfg(all(feature = "experimental-aio", feature = "experimental-write"))]
    pub(super) unsafe extern "C" fn aio_write_test(
        _: *mut c_void,
        _: *const c_char,
        _: *mut c_void,
        _: *const c_char,
        _: usize,
        _: u64,
    ) -> i32 {
        -libc::ENOSYS
    }
    #[cfg(feature = "experimental-aio")]
    unsafe extern "C" fn aio_result_test(_: *mut c_void) -> i32 {
        -libc::ENOSYS
    }
    #[cfg(feature = "experimental-aio")]
    unsafe extern "C" fn aio_release_test(_: *mut c_void) {}
    #[cfg(feature = "experimental-write")]
    unsafe extern "C" fn create_snapshot_test(_: *mut c_void, _: *mut u64) -> i32 {
        -libc::ENOSYS
    }
    #[cfg(feature = "experimental-write")]
    unsafe extern "C" fn remove_snapshot_test(_: *mut c_void, _: u64) -> i32 {
        -libc::ENOSYS
    }
    #[cfg(feature = "experimental-write")]
    unsafe extern "C" fn pool_list_test(_: *mut c_void, _: *mut c_char, _: usize) -> i32 {
        -libc::ENOSYS
    }
    #[cfg(feature = "experimental-write")]
    unsafe extern "C" fn pool_lookup_test(_: *mut c_void, _: *const c_char) -> i64 {
        -i64::from(libc::ENOSYS)
    }
    #[cfg(feature = "experimental-write")]
    unsafe extern "C" fn lock_exclusive_test(
        _: *mut c_void,
        _: *const c_char,
        _: *const c_char,
        _: *const c_char,
        _: *const c_char,
        _: *const c_void,
        _: u8,
    ) -> i32 {
        -libc::ENOSYS
    }
    #[cfg(feature = "experimental-write")]
    unsafe extern "C" fn lock_shared_test(
        _: *mut c_void,
        _: *const c_char,
        _: *const c_char,
        _: *const c_char,
        _: *const c_char,
        _: *const c_char,
        _: *const c_void,
        _: u8,
    ) -> i32 {
        -libc::ENOSYS
    }
    #[cfg(feature = "experimental-write")]
    unsafe extern "C" fn lock_unlock_test(
        _: *mut c_void,
        _: *const c_char,
        _: *const c_char,
        _: *const c_char,
    ) -> i32 {
        -libc::ENOSYS
    }
    #[cfg(feature = "experimental-write")]
    unsafe extern "C" fn notify_test(
        _: *mut c_void,
        _: *const c_char,
        _: *const c_char,
        _: i32,
        _: u64,
        reply: *mut *mut c_char,
        reply_len: *mut usize,
    ) -> i32 {
        unsafe {
            reply.write(ptr::null_mut());
            reply_len.write(0);
        };
        0
    }
    #[cfg(feature = "experimental-write")]
    unsafe extern "C" fn notify_free_test(_: *mut c_char) {}
    #[cfg(feature = "experimental-open")]
    unsafe extern "C" fn conf_get_test(
        _: *mut c_void,
        _: *const c_char,
        _: *mut c_char,
        _: usize,
    ) -> i32 {
        -libc::ENOENT
    }
    pub(super) fn fns() -> RadosFns {
        RadosFns {
            get_cluster,
            get_id,
            get_namespace,
            #[cfg(feature = "experimental-write")]
            pool_list: pool_list_test,
            #[cfg(feature = "experimental-write")]
            pool_lookup: pool_lookup_test,
            create2,
            set_namespace,
            destroy,
            read,
            stat: stat_test,
            #[cfg(feature = "experimental-write")]
            write,
            #[cfg(feature = "experimental-write")]
            set_write_context,
            #[cfg(feature = "experimental-write")]
            create_snapshot: create_snapshot_test,
            #[cfg(feature = "experimental-write")]
            remove_snapshot: remove_snapshot_test,
            snap_set_read,
            #[cfg(feature = "experimental-open")]
            list_lockers: list_lockers_test,
            #[cfg(feature = "experimental-write")]
            lock_exclusive: lock_exclusive_test,
            #[cfg(feature = "experimental-write")]
            lock_shared: lock_shared_test,
            #[cfg(feature = "experimental-write")]
            lock_unlock: lock_unlock_test,
            #[cfg(feature = "experimental-write")]
            notify: notify_test,
            #[cfg(feature = "experimental-write")]
            notify_free: notify_free_test,
            #[cfg(feature = "experimental-open")]
            conf_get: conf_get_test,
            #[cfg(feature = "experimental-aio")]
            aio: RadosAioFns {
                create: aio_create_test,
                read: aio_read_test,
                #[cfg(feature = "experimental-write")]
                write: aio_write_test,
                #[cfg(feature = "experimental-write")]
                writev: None,
                readv: None,
                result: aio_result_test,
                release: aio_release_test,
            },
        }
    }

    unsafe extern "C" fn create_data_pool(_: *mut c_void, pool: i64, out: *mut *mut c_void) -> i32 {
        assert!(pool == 7 || pool == 23);
        unsafe { out.write(Box::into_raw(Box::new(0u8)).cast()) };
        0
    }
    unsafe extern "C" fn fail_data_pool(
        cluster: *mut c_void,
        pool: i64,
        out: *mut *mut c_void,
    ) -> i32 {
        if pool == 23 {
            unsafe { out.write(Box::into_raw(Box::new(0u8)).cast()) };
            return -2;
        }
        unsafe { create_data_pool(cluster, pool, out) }
    }
    unsafe extern "C" fn destroy_bound(context: *mut c_void) {
        unsafe { drop(Box::from_raw(context.cast::<u8>())) };
        BIND_DESTROYS.fetch_add(1, Ordering::SeqCst);
    }
    unsafe extern "C" fn destroy_parent(context: *mut c_void) {
        unsafe { drop(Box::from_raw(context.cast::<u8>())) };
        PARENT_DESTROYS.fetch_add(1, Ordering::SeqCst);
    }

    #[test]
    fn data_pool_switch_is_atomic_and_failed_switch_preserves_old_context() {
        let before = BIND_DESTROYS.load(Ordering::SeqCst);
        let mut fns = fns();
        fns.create2 = create_data_pool;
        fns.destroy = destroy_bound;
        let mut owner =
            unsafe { ContextOwner::duplicate(fns, ptr::dangling_mut::<u8>().cast()) }.unwrap();
        let metadata = owner.metadata;
        let previous = owner.data;
        owner.bind_data_pool(23).unwrap();
        assert_eq!(owner.metadata, metadata);
        assert_ne!(owner.data, previous);
        assert_eq!(owner.data_pool, 23);
        assert_eq!(BIND_DESTROYS.load(Ordering::SeqCst), before + 1);
        owner.bind_data_pool(23).unwrap();
        assert_eq!(BIND_DESTROYS.load(Ordering::SeqCst), before + 1);
        drop(owner);
        assert_eq!(BIND_DESTROYS.load(Ordering::SeqCst), before + 3);

        fns.create2 = fail_data_pool;
        let owner =
            unsafe { ContextOwner::duplicate(fns, ptr::dangling_mut::<u8>().cast()) }.unwrap();
        let mut owner = owner;
        let previous = owner.data;
        assert!(matches!(
            owner.bind_data_pool(23),
            Err(ContextError::Remote(-2))
        ));
        assert_eq!(owner.data, previous);
        assert_eq!(owner.data_pool, 7);
        assert_eq!(BIND_DESTROYS.load(Ordering::SeqCst), before + 4);
        drop(owner);
        assert_eq!(BIND_DESTROYS.load(Ordering::SeqCst), before + 6);

        #[cfg(feature = "experimental-write")]
        {
            // Lifecycle ENOENT must retire the initial metadata-pool DATA
            // clone, retain configured pool identity and permit a real later
            // bind to that SAME pool once it exists. NULL is never destroyed.
            let mut owner =
                unsafe { ContextOwner::duplicate(fns, ptr::dangling_mut::<u8>().cast()) }.unwrap();
            let metadata = owner.metadata;
            let previous = BIND_DESTROYS.load(Ordering::SeqCst);
            owner.bind_lifecycle_data_pool(23).unwrap();
            assert_eq!(owner.metadata, metadata);
            assert_eq!(owner.data_pool, 23);
            assert!(owner.data.is_null());
            assert_eq!(BIND_DESTROYS.load(Ordering::SeqCst), previous + 2);
            owner.fns.create2 = create_data_pool;
            owner.bind_data_pool(23).unwrap();
            assert!(!owner.data.is_null());
            assert_ne!(owner.data, metadata);
            assert_eq!(BIND_DESTROYS.load(Ordering::SeqCst), previous + 2);
            drop(owner);
            assert_eq!(BIND_DESTROYS.load(Ordering::SeqCst), previous + 4);
        }
    }

    #[test]
    fn parent_pool_contexts_own_both_handles_and_reject_invalid_namespace() {
        let before = PARENT_DESTROYS.load(Ordering::SeqCst);
        let mut fns = fns();
        fns.create2 = create_data_pool;
        fns.destroy = destroy_parent;
        let owner =
            unsafe { ContextOwner::at_pool(fns, ptr::dangling_mut::<u8>().cast(), 23, b"ns") }
                .unwrap();
        assert_eq!((owner.pool, owner.data_pool), (23, 23));
        assert_ne!(owner.metadata, owner.data);
        drop(owner);
        assert_eq!(PARENT_DESTROYS.load(Ordering::SeqCst), before + 2);
        assert!(matches!(
            unsafe { ContextOwner::at_pool(fns, ptr::dangling_mut::<u8>().cast(), 23, b"bad\0ns") },
            Err(ContextError::InvalidNamespace)
        ));
        assert_eq!(PARENT_DESTROYS.load(Ordering::SeqCst), before + 2);
    }

    #[test]
    fn duplicate_owns_two_distinct_contexts_and_releases_them() {
        let before = DESTROYS.with(Cell::get);
        let owner =
            unsafe { ContextOwner::duplicate(fns(), ptr::dangling_mut::<u8>().cast()) }.unwrap();
        assert_ne!(owner.metadata, owner.data);
        drop(owner);
        assert_eq!(DESTROYS.with(Cell::get), before + 2);
    }

    #[test]
    fn namespace_query_grows_only_after_erange() {
        let mut functions = fns();
        functions.get_namespace = get_long_namespace;
        assert_eq!(
            read_namespace(functions, ptr::dangling_mut::<u8>().cast()).unwrap(),
            vec![b'n'; 257]
        );
    }

    #[test]
    fn null_input_releases_nothing() {
        assert!(matches!(
            unsafe { ContextOwner::duplicate(fns(), ptr::null_mut()) },
            Err(ContextError::InvalidInput)
        ));
    }

    #[test]
    fn data_object_existence_uses_public_stat_status() {
        let io = ptr::dangling_mut::<u8>().cast();
        assert_eq!(unsafe { object_exists(stat_test, io, c"present") }, 0);
        assert_eq!(
            unsafe { object_exists(stat_test, io, c"missing") },
            -libc::ENOENT
        );
    }

    #[test]
    fn bounded_data_read_handles_short_reads_exact_limit_and_overflow() {
        let payload = vec![0x5a; DATA_OBJECT_READ_CHUNK + 19];
        let decoded = read_data_object_bounded(payload.len() as u64, |buffer, offset| {
            let start = offset as usize;
            let count = buffer.len().min(payload.len().saturating_sub(start));
            buffer[..count].copy_from_slice(&payload[start..start + count]);
            count as i32
        })
        .unwrap();
        assert_eq!(decoded, payload);

        let payload = b"short";
        let decoded = read_data_object_bounded(8, |buffer, offset| {
            let start = offset as usize;
            let count = buffer.len().min(payload.len().saturating_sub(start));
            buffer[..count].copy_from_slice(&payload[start..start + count]);
            count as i32
        })
        .unwrap();
        assert_eq!(decoded, payload);

        let payload = b"too long";
        assert_eq!(
            read_data_object_bounded(4, |buffer, offset| {
                let start = offset as usize;
                let count = buffer.len().min(payload.len().saturating_sub(start));
                buffer[..count].copy_from_slice(&payload[start..start + count]);
                count as i32
            }),
            Err(-libc::EOVERFLOW)
        );
    }

    #[test]
    fn bounded_data_read_preserves_remote_errors_and_rejects_zero_limit() {
        assert_eq!(
            read_data_object_bounded(12, |_, _| -libc::EIO),
            Err(-libc::EIO)
        );
        assert_eq!(read_data_object_bounded(0, |_, _| 0), Err(-libc::EINVAL));
    }

    #[test]
    fn journal_data_read_streams_records_and_probes_exact_limit() {
        let mut payload = Vec::new();
        rustyrbd::encode_journal_record(4, 2, b"first", &mut payload).unwrap();
        let mut second = Vec::new();
        rustyrbd::encode_journal_record(5, 2, b"second", &mut second).unwrap();
        payload.extend_from_slice(&second);
        let records = read_journal_object_records(payload.len() as u64, 3, 0, |buffer, offset| {
            let start = offset as usize;
            if start == payload.len() {
                return 0;
            }
            let count = buffer.len().min(payload.len() - start);
            buffer[..count].copy_from_slice(&payload[start..start + count]);
            count as i32
        })
        .unwrap();
        assert_eq!(
            records
                .iter()
                .map(|record| (
                    record.object_number,
                    record.object_offset,
                    record.entry_tid,
                    record.tag_tid,
                    record.data.as_slice(),
                ))
                .collect::<Vec<_>>(),
            [
                (3, 0, 4, 2, b"first".as_slice()),
                (3, 38, 5, 2, b"second".as_slice()),
            ]
        );

        let records = read_journal_object_records(payload.len() as u64, 3, 38, |buffer, offset| {
            let start = offset as usize;
            if start == payload.len() {
                return 0;
            }
            let count = buffer.len().min(payload.len() - start);
            buffer[..count].copy_from_slice(&payload[start..start + count]);
            count as i32
        })
        .unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].object_offset, 38);
        assert_eq!(records[0].entry_tid, 5);
    }

    #[test]
    fn journal_data_read_rejects_truncated_tail_and_over_limit_object() {
        let mut payload = Vec::new();
        rustyrbd::encode_journal_record(1, 1, b"payload", &mut payload).unwrap();
        let truncated = &payload[..20];
        assert_eq!(
            read_journal_object_records(30, 0, 0, |buffer, offset| {
                let start = offset as usize;
                let count = buffer.len().min(truncated.len().saturating_sub(start));
                buffer[..count].copy_from_slice(&truncated[start..start + count]);
                count as i32
            }),
            Err(-libc::EBADMSG)
        );
        assert_eq!(
            read_journal_object_records(8, 0, 0, |buffer, offset| {
                let start = offset as usize;
                let count = buffer.len().min(payload.len().saturating_sub(start));
                buffer[..count].copy_from_slice(&payload[start..start + count]);
                count as i32
            }),
            Err(-libc::EOVERFLOW)
        );
    }

    #[test]
    fn ranged_data_read_validates_buffers_offsets_and_provider_counts() {
        let mut output = [0u8; 3];
        let count = RadosContextPair::read_data_object_range(&mut output, 7, |buffer, offset| {
            assert_eq!(offset, 7);
            buffer.copy_from_slice(b"abc");
            3
        })
        .unwrap();
        assert_eq!(count, 3);
        assert_eq!(&output, b"abc");

        assert_eq!(
            RadosContextPair::read_data_object_range(&mut output, 0, |_, _| -libc::EIO),
            Err(-libc::EIO)
        );
        assert_eq!(
            RadosContextPair::read_data_object_range(&mut output, 0, |_, _| 4),
            Err(-libc::EIO)
        );
        assert_eq!(
            RadosContextPair::read_data_object_range(&mut [], 0, |_, _| {
                panic!("empty read submitted")
            }),
            Err(-libc::EINVAL)
        );
    }

    #[test]
    fn missing_provider_symbol_maps_to_unsupported() {
        assert!(matches!(
            provider_unavailable(ContextError::MissingSymbol("missing".into())),
            ContextError::Remote(status) if status == -libc::ENOSYS
        ));
    }

    #[test]
    fn failed_second_context_releases_the_first() {
        FAIL_CREATES.store(0, Ordering::SeqCst);
        let mut api = fns();
        api.create2 = create_then_fail;
        api.destroy = destroy_failure;
        assert!(matches!(
            unsafe { ContextOwner::duplicate(api, ptr::dangling_mut::<u8>().cast()) },
            Err(ContextError::Remote(-5))
        ));
        assert_eq!(FAIL_DESTROYS.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn loads_pinned_own_rados_symbols_when_artifact_is_supplied() {
        let Some(path) = std::env::var_os("RBD_TEST_LIBRADOS_PATH") else {
            return;
        };
        // The consumer's library lives in the global scope of the process.
        // The artifact has to provide the entry points there, so the test
        // opens it with the global flag and resolves the entry points the
        // same way the production path does.
        let _library = unsafe {
            libloading::os::unix::Library::open(
                Some(path),
                libloading::os::unix::RTLD_LAZY | libloading::os::unix::RTLD_GLOBAL,
            )
        }
        .unwrap();
        unsafe { RadosFns::load(&Symbols) }.unwrap();
        unsafe { class_read::ReadFns::load(&Symbols) }.unwrap();
    }
}
