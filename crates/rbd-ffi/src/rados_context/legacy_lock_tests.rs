// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! WP-5 S1 fake-provider tests for the legacy lock object and limit getter
//! (doc/spec/rustyrbd/ffi-format1-image.md "Legacy advisory locks" and the
//! per-call table row for `rbd_lock_exclusive/shared`, `rbd_unlock`,
//! `rbd_break_lock` and `rbd_snap_get_limit`):
//!
//! - the v1 handle targets `<name>.rbd`, the v2 handle `rbd_header.<id>`;
//! - no `rbd_header.<name>` object is created or touched on v1;
//! - lock/unlock success sends the header-update notify on the handle's
//!   header object; format-2 lock/unlock notifies nothing;
//! - `rbd_snap_get_limit` issues the real `snapshot_get_limit` class call on
//!   the header object for both formats (the WP-2 v1 shortcut is gone);
//! - `rbd_break_lock` and the blocklist settings read their config from the
//!   handle's header object. The class break itself needs the provider's
//!   write-op symbols, unavailable in the unit test process: the call stops
//!   there with `-ENOSYS` after the object-targeted config reads; with the
//!   blocklist enabled it stops at the missing blocklist symbols with
//!   `-ENOENT` after the object-targeted `lock.get_info` read.

use super::class_read::ReadFns;
use super::{ContextOwner, RadosContextPair, Symbols};
use std::cell::{Cell, RefCell};
use std::ffi::{CStr, c_char, c_void};
use std::ptr;

unsafe extern "C" {
    fn malloc(size: usize) -> *mut c_void;
    fn free(pointer: *mut c_void);
}

/// One recorded rados lock/unlock call: `(object, lock name, cookie, tag)`.
type LockEvent = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

/// Every object name the fake provider saw, in order.
#[derive(Clone, Default)]
struct Events {
    objects: Vec<Vec<u8>>,
    /// Recorded rados lock/unlock calls.
    locks: Vec<LockEvent>,
    /// `(object, class, method)` of class write ops.
    writes: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)>,
    /// `(object, payload, timeout_ms)` of notifies.
    notifies: Vec<(Vec<u8>, Vec<u8>, u64)>,
}

impl Events {
    fn touched(&self, object: &[u8]) -> bool {
        self.objects.iter().any(|name| name.as_slice() == object)
    }
}

thread_local! {
    static EVENTS: RefCell<Events> = const {
        RefCell::new(Events {
            objects: Vec::new(),
            locks: Vec::new(),
            writes: Vec::new(),
            notifies: Vec::new(),
        })
    };
    /// Fake `conf_get` values; an absent key answers `-ENOENT`.
    static CONFIG: RefCell<Vec<(Vec<u8>, Vec<u8>)>> = const { RefCell::new(Vec::new()) };
    /// Result of the fake rados lock/unlock calls.
    static LOCK_RESULT: Cell<i32> = const { Cell::new(0) };
    /// The `snapshot_get_limit` class reply value (8 little-endian bytes).
    static SNAPSHOT_LIMIT: Cell<u64> = const { Cell::new(7) };
    /// The `lock.get_info` reply for break-lock blocklist inspection.
    static LOCK_INFO: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
}

fn cstr(pointer: *const c_char) -> Vec<u8> {
    unsafe { CStr::from_ptr(pointer) }.to_bytes().to_vec()
}

fn with_events<T>(f: impl FnOnce(&mut Events) -> T) -> T {
    EVENTS.with(|events| f(&mut events.borrow_mut()))
}

fn reset() {
    EVENTS.with(|events| *events.borrow_mut() = Events::default());
    CONFIG.with(|config| config.borrow_mut().clear());
    LOCK_RESULT.with(|result| result.set(0));
    SNAPSHOT_LIMIT.with(|limit| limit.set(7));
    LOCK_INFO.with(|info| *info.borrow_mut() = None);
}

/// The injected `rados_notify2` fake: records the object, payload and
/// timeout; the reply is empty and needs no free.
unsafe extern "C" fn notify_rec(
    _: *mut c_void,
    name: *const c_char,
    data: *const c_char,
    len: i32,
    timeout_ms: u64,
    reply: *mut *mut c_char,
    reply_len: *mut usize,
) -> i32 {
    let payload = if len <= 0 {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(data.cast(), len as usize) }.to_vec()
    };
    with_events(|events| {
        let object = cstr(name);
        events.objects.push(object.clone());
        events.notifies.push((object, payload, timeout_ms));
    });
    unsafe {
        reply.write(ptr::null_mut());
        reply_len.write(0);
    };
    0
}

/// The injected `rados_buffer_free` fake: the recorded notify never replies.
unsafe extern "C" fn notify_free_rec(_: *mut c_char) {}

/// The injected `rados_conf_get` fake: answers the pinned test values.
unsafe extern "C" fn conf_get_rec(
    _: *mut c_void,
    name: *const c_char,
    buffer: *mut c_char,
    capacity: usize,
) -> i32 {
    let key = cstr(name);
    let value = CONFIG.with(|config| {
        config
            .borrow()
            .iter()
            .find(|(known, _)| known.as_slice() == key)
            .map(|(_, value)| value.clone())
    });
    let Some(value) = value else {
        return -libc::ENOENT;
    };
    if value.len() + 1 > capacity {
        return -libc::ERANGE;
    }
    unsafe {
        ptr::copy_nonoverlapping(value.as_ptr().cast(), buffer, value.len());
        buffer.add(value.len()).write(0);
    };
    0
}

// The injectable provider fakes.

struct FakeCall {
    method: Vec<u8>,
    output: *mut c_char,
    capacity: usize,
    used: *mut usize,
    rval: *mut i32,
    allocated: bool,
}

unsafe extern "C" fn read_op_create() -> *mut c_void {
    Box::into_raw(Box::new(Vec::<FakeCall>::new())).cast()
}
unsafe extern "C" fn read_op_release(handle: *mut c_void) {
    unsafe { drop(Box::from_raw(handle.cast::<Vec<FakeCall>>())) };
}
unsafe extern "C" fn exec_user_buf(
    handle: *mut c_void,
    _: *const c_char,
    method: *const c_char,
    _: *const c_char,
    _: usize,
    output: *mut c_char,
    capacity: usize,
    used: *mut usize,
    rval: *mut i32,
) {
    unsafe { &mut *handle.cast::<Vec<FakeCall>>() }.push(FakeCall {
        method: cstr(method),
        output,
        capacity,
        used,
        rval,
        allocated: false,
    });
}
unsafe extern "C" fn exec_allocated(
    handle: *mut c_void,
    class: *const c_char,
    method: *const c_char,
    input: *const c_char,
    length: usize,
    output: *mut *mut c_char,
    used: *mut usize,
    rval: *mut i32,
) {
    unsafe {
        exec_user_buf(
            handle,
            class,
            method,
            input,
            length,
            output.cast(),
            usize::MAX,
            used,
            rval,
        )
    };
    unsafe { &mut *handle.cast::<Vec<FakeCall>>() }
        .last_mut()
        .unwrap()
        .allocated = true;
}
unsafe extern "C" fn buffer_free(pointer: *mut c_char) {
    unsafe { free(pointer.cast()) };
}

/// A 112-byte format-1 header: order 22, size 4096, one snapshot `s1`
/// (id 3, size 1000), block prefix `rb.1.1.1`.
fn legacy_header_bytes() -> Vec<u8> {
    let mut bytes = vec![0u8; rustyrbd::LEGACY_HEADER_FIXED_BYTES];
    bytes[..34].copy_from_slice(rustyrbd::RBD_HEADER_TEXT);
    bytes[40..48].copy_from_slice(b"rb.1.1.1");
    bytes[76] = 22;
    bytes[80..88].copy_from_slice(&4096u64.to_le_bytes());
    bytes[88..96].copy_from_slice(&3u64.to_le_bytes());
    bytes[96..100].copy_from_slice(&1u32.to_le_bytes());
    bytes[104..112].copy_from_slice(&3u64.to_le_bytes());
    bytes.extend_from_slice(&3u64.to_le_bytes());
    bytes.extend_from_slice(&1000u64.to_le_bytes());
    bytes.extend_from_slice(b"s1\0");
    bytes
}

/// The `rbd.snap_list` reply for one snapshot `s1` (id 3, size 1000).
fn legacy_snap_list_output() -> Vec<u8> {
    let mut reply = Vec::new();
    reply.extend_from_slice(&3u64.to_le_bytes());
    reply.extend_from_slice(&1u32.to_le_bytes());
    reply.extend_from_slice(&3u64.to_le_bytes());
    reply.extend_from_slice(&1000u64.to_le_bytes());
    reply.extend_from_slice(&2u32.to_le_bytes());
    reply.extend_from_slice(b"s1");
    reply
}

fn header_outputs() -> [Vec<u8>; 4] {
    let mut size = vec![22];
    size.extend_from_slice(&4096u64.to_le_bytes());
    let mut features = 0u64.to_le_bytes().to_vec();
    features.extend_from_slice(&0u64.to_le_bytes());
    let mut prefix = 8u32.to_le_bytes().to_vec();
    prefix.extend_from_slice(b"data.img");
    [size, features, prefix, (-1i64).to_le_bytes().to_vec()]
}

fn envelope(body: &[u8]) -> Vec<u8> {
    let mut value = vec![1, 1];
    value.extend_from_slice(&(body.len() as u32).to_le_bytes());
    value.extend_from_slice(body);
    value
}

fn refresh_outputs() -> Vec<Vec<u8>> {
    let mut parent = (-1i64).to_le_bytes().to_vec();
    parent.extend_from_slice(&0u32.to_le_bytes());
    parent.extend_from_slice(&0u32.to_le_bytes());
    parent.extend_from_slice(&opwire::NOSNAP.to_le_bytes());
    let mut group = (-1i64).to_le_bytes().to_vec();
    group.extend_from_slice(&0u32.to_le_bytes());
    let mut snapcontext = 1u64.to_le_bytes().to_vec();
    snapcontext.extend_from_slice(&1u32.to_le_bytes());
    snapcontext.extend_from_slice(&1u64.to_le_bytes());
    vec![
        0u64.to_le_bytes().to_vec(),
        snapcontext,
        envelope(&parent),
        vec![0],
        envelope(&group),
    ]
}

fn timestamp_outputs() -> Vec<Vec<u8>> {
    [11u32, 12, 13]
        .into_iter()
        .map(|second| {
            let mut bytes = second.to_le_bytes().to_vec();
            bytes.extend_from_slice(&345u32.to_le_bytes());
            bytes
        })
        .collect()
}

/// The denc `lock.get_info` reply of one legacy holder `client.<num>` at a
/// pinned v4 address.
fn legacy_holder_info(entity_num: i64) -> Vec<u8> {
    use denc::Encode;
    use denc::types::{EntityAddr, EntityName};
    let holder = rustyrbd::LockHolder {
        entity: EntityName::client(entity_num),
        cookie: b"cookie".to_vec(),
        address: EntityAddr::v4(EntityAddr::TYPE_LEGACY, 5, [10, 0, 0, 1], 3300),
        description: Vec::new(),
    };
    let mut encoder = denc::Encoder::with_capacity(128);
    encoder
        .versioned(1, 1, |e| {
            e.count(1)?;
            e.versioned(1, 1, |e| {
                holder.entity.encode(e)?;
                e.bytes(&holder.cookie)
            })?;
            e.versioned(1, 1, |e| {
                denc::types::UTime::new(0, 0).encode(e)?;
                holder.address.encode(e)?;
                e.bytes(&holder.description)
            })?;
            e.u8(1)?;
            e.bytes(b"internal")
        })
        .expect("lock info reply");
    encoder.into_vec()
}

/// The fake class-read endpoint: it records the object and answers the
/// pinned queries of the two test images; anything else is `-ENOENT`.
unsafe extern "C" fn class_operate(
    handle: *mut c_void,
    _: *mut c_void,
    object: *const c_char,
    flags: i32,
) -> i32 {
    if flags != 0 {
        return -22;
    }
    let object = cstr(object);
    with_events(|events| events.objects.push(object.clone()));
    let calls = unsafe { &mut *handle.cast::<Vec<FakeCall>>() };
    let first = calls.first().map(|call| call.method.as_slice());
    let outputs: Option<Vec<Vec<u8>>> = match (object.as_slice(), first, calls.len()) {
        (b"rbd_id.disk", Some(b"get_id"), 1) => {
            let mut id = 6u32.to_le_bytes().to_vec();
            id.extend_from_slice(b"image1");
            Some(vec![id])
        }
        (b"rbd_header.image1", Some(b"get_size"), 4) => {
            if calls[1].method == b"get_features"
                && calls[2].method == b"get_object_prefix"
                && calls[3].method == b"get_data_pool"
            {
                Some(header_outputs().into())
            } else {
                return -22;
            }
        }
        (b"rbd_header.image1", Some(b"get_flags"), 5) => {
            if calls[1].method == b"get_snapcontext"
                && calls[2].method == b"parent_get"
                && calls[3].method == b"parent_overlap_get"
                && calls[4].method == b"image_group_get"
            {
                Some(refresh_outputs())
            } else {
                return -22;
            }
        }
        (b"rbd_header.image1", Some(b"get_create_timestamp"), 3) => {
            if calls[1].method == b"get_access_timestamp"
                && calls[2].method == b"get_modify_timestamp"
            {
                Some(timestamp_outputs())
            } else {
                return -22;
            }
        }
        (b"rbd_header.image1", Some(b"snapshot_get_limit"), 1) => {
            Some(vec![SNAPSHOT_LIMIT.with(Cell::get).to_le_bytes().to_vec()])
        }
        (b"legacy.rbd", Some(b"snap_list"), 1) => Some(vec![legacy_snap_list_output()]),
        (b"legacy.rbd", Some(b"snapshot_get_limit"), 1) => {
            Some(vec![SNAPSHOT_LIMIT.with(Cell::get).to_le_bytes().to_vec()])
        }
        (b"legacy.rbd", Some(b"get_info"), 1) => LOCK_INFO
            .with(|info| info.borrow().clone())
            .map(|reply| vec![reply]),
        (_, Some(b"metadata_get"), _) => return -2,
        _ => None,
    };
    let Some(outputs) = outputs else {
        return -2;
    };
    write_outputs(calls, outputs)
}

fn write_outputs(calls: &mut [FakeCall], outputs: Vec<Vec<u8>>) -> i32 {
    for (call, output) in calls.iter_mut().zip(outputs) {
        if !call.allocated && output.len() > call.capacity {
            return -34;
        }
        unsafe {
            if call.allocated {
                let pointer = if output.is_empty() {
                    ptr::null_mut()
                } else {
                    let pointer = malloc(output.len()).cast::<c_char>();
                    if pointer.is_null() {
                        return -12;
                    }
                    ptr::copy_nonoverlapping(output.as_ptr().cast(), pointer, output.len());
                    pointer
                };
                call.output.cast::<*mut c_char>().write(pointer);
            } else {
                ptr::copy_nonoverlapping(output.as_ptr().cast(), call.output, output.len());
            }
            call.used.write(output.len());
            call.rval.write(0);
        };
    }
    0
}

unsafe extern "C" fn last_version(_: *mut c_void) -> u64 {
    37
}

fn read_fns() -> ReadFns {
    ReadFns {
        create: read_op_create,
        release: read_op_release,
        exec_user_buf,
        exec_allocated,
        buffer_free,
        operate: class_operate,
        last_version,
    }
}

unsafe extern "C" fn read_legacy(
    _: *mut c_void,
    object: *const c_char,
    buffer: *mut c_char,
    length: usize,
    offset: u64,
) -> i32 {
    let object = cstr(object);
    with_events(|events| events.objects.push(object.clone()));
    if object != b"legacy.rbd" {
        return -libc::ENOENT;
    }
    let bytes = legacy_header_bytes();
    let start = offset as usize;
    if start >= bytes.len() {
        return 0;
    }
    let count = (bytes.len() - start).min(length);
    unsafe {
        ptr::copy_nonoverlapping(bytes[start..start + count].as_ptr().cast(), buffer, count);
    };
    count as i32
}

fn record_lock(
    object: *const c_char,
    name: *const c_char,
    cookie: *const c_char,
    tag: *const c_char,
) -> i32 {
    let tag = if tag.is_null() { Vec::new() } else { cstr(tag) };
    with_events(|events| {
        let object = cstr(object);
        events.objects.push(object.clone());
        events.locks.push((object, cstr(name), cstr(cookie), tag));
    });
    LOCK_RESULT.with(Cell::get)
}

unsafe extern "C" fn lock_exclusive_rec(
    _: *mut c_void,
    object: *const c_char,
    name: *const c_char,
    cookie: *const c_char,
    tag: *const c_char,
    _: *const c_void,
    _: u8,
) -> i32 {
    record_lock(object, name, cookie, tag)
}

unsafe extern "C" fn lock_shared_rec(
    _: *mut c_void,
    object: *const c_char,
    name: *const c_char,
    cookie: *const c_char,
    tag: *const c_char,
    _: *const c_char,
    _: *const c_void,
    _: u8,
) -> i32 {
    record_lock(object, name, cookie, tag)
}

unsafe extern "C" fn lock_unlock_rec(
    _: *mut c_void,
    object: *const c_char,
    name: *const c_char,
    cookie: *const c_char,
) -> i32 {
    record_lock(object, name, cookie, ptr::null())
}

/// The pool-scope context of the blocklist settings uses the default
/// namespace; the base fake asserts the test namespace.
unsafe extern "C" fn set_namespace_rec(_: *mut c_void, _: *const c_char) {}

fn pair() -> RadosContextPair {
    let mut fns = super::tests::fns();
    fns.read = read_legacy;
    fns.lock_exclusive = lock_exclusive_rec;
    fns.lock_shared = lock_shared_rec;
    fns.lock_unlock = lock_unlock_rec;
    fns.set_namespace = set_namespace_rec;
    fns.notify = notify_rec;
    fns.notify_free = notify_free_rec;
    fns.conf_get = conf_get_rec;
    RadosContextPair {
        owner: ContextOwner {
            fns,
            metadata: Box::into_raw(Box::new(0u8)).cast(),
            data: Box::into_raw(Box::new(0u8)).cast(),
            pool: 7,
            data_pool: 7,
            namespace: b"ns".to_vec(),
        },
        read_fns: read_fns(),
        symbols: Symbols,
        #[cfg(all(
            feature = "experimental-open",
            target_os = "linux",
            target_env = "gnu",
            target_pointer_width = "64"
        ))]
        sparse_provider: std::sync::Arc::default(),
    }
}

/// The blocklist-still-disabled config both test images resolve.
fn blocklist_disabled() {
    CONFIG.with(|config| {
        config
            .borrow_mut()
            .push((b"rbd_blocklist_on_break_lock".to_vec(), b"false".to_vec()));
        config
            .borrow_mut()
            .push((b"rbd_blocklist_expire_seconds".to_vec(), b"0".to_vec()));
    });
}

fn open_v1() -> *mut c_void {
    let handle = crate::image_api::open_read_only_with_pair(pair(), b"legacy", false, None)
        .expect("format-1 open");
    assert!(handle.is_legacy());
    Box::into_raw(handle).cast()
}

fn open_v2() -> *mut c_void {
    let handle = crate::image_api::open_read_only_with_pair(pair(), b"disk", false, None)
        .expect("format-2 open");
    assert!(!handle.is_legacy());
    Box::into_raw(handle).cast()
}

fn close(image: *mut c_void) {
    assert_eq!(unsafe { crate::rbd_close(image) }, 0);
}

#[test]
fn legacy_locks_target_the_v1_header_and_notify_it() {
    reset();
    blocklist_disabled();
    let image = open_v1();

    assert_eq!(
        unsafe { crate::rbd_lock_exclusive(image, c"cookie".as_ptr()) },
        0
    );
    // A shared lock on top of the exclusive one is refused by the provider.
    LOCK_RESULT.with(|result| result.set(-libc::EBUSY));
    assert_eq!(
        unsafe { crate::rbd_lock_shared(image, c"cookie".as_ptr(), c"tag".as_ptr()) },
        -libc::EBUSY
    );
    LOCK_RESULT.with(|result| result.set(0));
    assert_eq!(
        unsafe { crate::rbd_lock_shared(image, c"cookie".as_ptr(), c"tag".as_ptr()) },
        0
    );
    assert_eq!(unsafe { crate::rbd_unlock(image, c"cookie".as_ptr()) }, 0);

    let events = EVENTS.with(|events| events.borrow().clone());
    assert_eq!(
        events.locks,
        [
            (
                b"legacy.rbd".to_vec(),
                b"rbd_lock".to_vec(),
                b"cookie".to_vec(),
                Vec::new()
            ),
            (
                b"legacy.rbd".to_vec(),
                b"rbd_lock".to_vec(),
                b"cookie".to_vec(),
                b"tag".to_vec()
            ),
            (
                b"legacy.rbd".to_vec(),
                b"rbd_lock".to_vec(),
                b"cookie".to_vec(),
                b"tag".to_vec()
            ),
            (
                b"legacy.rbd".to_vec(),
                b"rbd_lock".to_vec(),
                b"cookie".to_vec(),
                Vec::new()
            ),
        ]
    );
    // One header-update notify per successful lock/unlock, on the v1 header.
    let notify = (
        b"legacy.rbd".to_vec(),
        rustyrbd::HEADER_UPDATE_NOTIFY.to_vec(),
        5_000,
    );
    assert_eq!(
        events.notifies,
        vec![notify.clone(), notify.clone(), notify]
    );
    // The format-2 header name of this image is neither locked nor created.
    assert!(!events.touched(b"rbd_header.legacy"));
    assert!(events.writes.is_empty());
    close(image);
}

#[test]
fn legacy_lock_failure_notifies_nothing() {
    reset();
    blocklist_disabled();
    let image = open_v1();
    LOCK_RESULT.with(|result| result.set(-libc::EBUSY));
    assert_eq!(
        unsafe { crate::rbd_lock_exclusive(image, c"cookie".as_ptr()) },
        -libc::EBUSY
    );
    let events = EVENTS.with(|events| events.borrow().clone());
    assert!(events.notifies.is_empty());
    assert!(!events.touched(b"rbd_header.legacy"));
    close(image);
}

#[test]
fn format2_locks_keep_the_v2_header_and_notify_nothing() {
    reset();
    blocklist_disabled();
    let image = open_v2();

    assert_eq!(
        unsafe { crate::rbd_lock_exclusive(image, c"cookie".as_ptr()) },
        0
    );
    assert_eq!(unsafe { crate::rbd_unlock(image, c"cookie".as_ptr()) }, 0);

    let events = EVENTS.with(|events| events.borrow().clone());
    assert_eq!(events.locks.len(), 2);
    assert!(
        events
            .locks
            .iter()
            .all(|(object, ..)| object == b"rbd_header.image1")
    );
    // Stock format-2 lock/unlock sends no header-update notification.
    assert!(events.notifies.is_empty());
    close(image);
}

#[test]
fn legacy_break_lock_targets_the_v1_header() {
    reset();
    blocklist_disabled();
    let image = open_v1();

    // The class break needs the provider's write-op symbols, absent in the
    // unit test process: the call stops there after the v1 header reads.
    let status = unsafe { crate::rbd_break_lock(image, c"client.5".as_ptr(), c"cookie".as_ptr()) };

    let events = EVENTS.with(|events| events.borrow().clone());
    // The blocklist-disabled settings read the config from the v1 header.
    assert!(events.touched(b"legacy.rbd"));
    assert!(events.writes.is_empty());
    assert!(events.notifies.is_empty());
    assert!(!events.touched(b"rbd_header.legacy"));
    assert_eq!(status, -libc::ENOSYS);
    close(image);
}

#[test]
fn legacy_break_lock_with_blocklist_reads_lock_info_from_the_v1_header() {
    reset();
    CONFIG.with(|config| {
        config
            .borrow_mut()
            .push((b"rbd_blocklist_on_break_lock".to_vec(), b"true".to_vec()));
        config
            .borrow_mut()
            .push((b"rbd_blocklist_expire_seconds".to_vec(), b"0".to_vec()));
    });
    LOCK_INFO.with(|info| *info.borrow_mut() = Some(legacy_holder_info(5)));
    let image = open_v1();

    // The get_info probe runs on the v1 header; the blocklist add needs the
    // provider's blocklist symbols, unavailable in the unit test process.
    let status = unsafe { crate::rbd_break_lock(image, c"client.5".as_ptr(), c"cookie".as_ptr()) };

    let events = EVENTS.with(|events| events.borrow().clone());
    assert!(events.touched(b"legacy.rbd"));
    assert!(events.writes.is_empty());
    assert!(events.notifies.is_empty());
    assert!(!events.touched(b"rbd_header.legacy"));
    // A missing provider symbol is an unsupported feature on every path, the
    // blocklist-disabled break in `legacy_break_lock_targets_the_v1_header`
    // included.
    assert_eq!(status, -libc::ENOSYS);
    close(image);
}

#[test]
fn format2_break_lock_targets_the_v2_header() {
    reset();
    blocklist_disabled();
    let image = open_v2();

    let status = unsafe { crate::rbd_break_lock(image, c"client.5".as_ptr(), c"cookie".as_ptr()) };

    let events = EVENTS.with(|events| events.borrow().clone());
    assert!(events.touched(b"rbd_header.image1"));
    assert!(events.writes.is_empty());
    assert!(events.notifies.is_empty());
    assert_eq!(status, -libc::ENOSYS);
    close(image);
}

#[test]
fn legacy_snap_get_limit_issues_the_class_call_on_the_v1_header() {
    reset();
    blocklist_disabled();
    SNAPSHOT_LIMIT.with(|limit| limit.set(3));
    let image = open_v1();

    let mut limit = u64::MAX;
    assert_eq!(unsafe { crate::rbd_snap_get_limit(image, &mut limit) }, 0);
    assert_eq!(limit, 3);

    let events = EVENTS.with(|events| events.borrow().clone());
    assert!(!events.touched(b"rbd_header.legacy"));
    close(image);
}

#[test]
fn format2_snap_get_limit_keeps_the_v2_header_class_call() {
    reset();
    blocklist_disabled();
    SNAPSHOT_LIMIT.with(|limit| limit.set(5));
    let image = open_v2();

    let mut limit = 0u64;
    assert_eq!(unsafe { crate::rbd_snap_get_limit(image, &mut limit) }, 0);
    assert_eq!(limit, 5);
    close(image);
}
