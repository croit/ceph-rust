// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Fake provider for the NON_PRIMARY read-only gate matrix (WP-4 B).
//!
//! It serves one format-2 image (`image1`, directory name `disk`) through the
//! class-read bridge: the four-call header query, the five-call head refresh,
//! the single-call writable `get_features` probe and `rbd_directory`'s
//! `dir_get_name`. The feature word is test-controlled, so a test can make the
//! NON_PRIMARY bit appear and disappear between refreshes. Every class call is
//! recorded, as is every plain and every asynchronous object write: a
//! read-only row must issue no mutation, and an asynchronous write lands in
//! the served image so a test can read it back.

use super::{
    ContextOwner, RadosContextPair, Symbols, class_read::ReadFns, tests::fns as generic_fns,
};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::ffi::{CStr, c_char, c_int, c_void};
use std::ptr;

/// The served image size (order 22, one partial object).
pub(crate) const IMAGE_SIZE: u64 = 4096;
/// The served object order.
pub(crate) const ORDER: u8 = 22;
/// The served data-object prefix.
const PREFIX: &[u8] = b"data.img";
/// The pinned read-only feature mask of the class `get_features` reply.
const READ_ONLY_MASK: u64 = 2179;
/// The pinned writable feature mask of the class `get_features` reply.
const WRITABLE_MASK: u64 = 4095;

/// One recorded asynchronous object write: object name, object offset and
/// payload.
pub(crate) type AioWrite = (Vec<u8>, u64, Vec<u8>);

thread_local! {
    /// The feature word the fake header reports.
    static FEATURES: Cell<u64> = const { Cell::new(0) };
    /// Every class call received: `(object, method)`.
    static CLASS_CALLS: RefCell<Vec<(Vec<u8>, Vec<u8>)>> = const { RefCell::new(Vec::new()) };
    /// Every plain object write received: the object name.
    static OBJECT_WRITES: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    /// Every asynchronous object write received: the object name, the object
    /// offset and the copied payload.
    static AIO_WRITES: RefCell<Vec<AioWrite>> = const { RefCell::new(Vec::new()) };
    /// The data objects the provider serves, by object name.
    static OBJECTS: RefCell<BTreeMap<Vec<u8>, Vec<u8>>> = const { RefCell::new(BTreeMap::new()) };
    /// The image size the header reports.
    static SIZE: Cell<u64> = const { Cell::new(IMAGE_SIZE) };
    /// The parent spec and overlap the head refresh reports, if any.
    static PARENT: RefCell<Option<(rustyrbd::ParentSpec, u64)>> = const { RefCell::new(None) };
    /// The SnapContext snapshot IDs the head refresh reports, descending.
    static SNAPSHOTS: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
    /// The errno every class call answers instead of serving, or zero.
    static FAILURE: Cell<c_int> = const { Cell::new(0) };
    /// The errno a read of the named data object answers, by object name.
    static OBJECT_FAILURES: RefCell<BTreeMap<Vec<u8>, c_int>> = const { RefCell::new(BTreeMap::new()) };
    /// Whether this thread's asynchronous completions are held for the test
    /// (`hold_completions`).
    static HOLD_COMPLETIONS: Cell<bool> = const { Cell::new(false) };
    /// Held provider completions in submission order.
    static HELD_COMPLETIONS: RefCell<Vec<*mut c_void>> = const { RefCell::new(Vec::new()) };
}

/// Reset the recorded calls and serve `features`.
pub(crate) fn reset(features: u64) {
    FEATURES.with(|value| value.set(features));
    CLASS_CALLS.with(|calls| calls.borrow_mut().clear());
    OBJECT_WRITES.with(|writes| writes.borrow_mut().clear());
    AIO_WRITES.with(|writes| writes.borrow_mut().clear());
    SIZE.with(|size| size.set(IMAGE_SIZE));
    PARENT.with(|parent| parent.borrow_mut().take());
    SNAPSHOTS.with(|snapshots| snapshots.borrow_mut().clear());
    FAILURE.with(|failure| failure.set(0));
    OBJECT_FAILURES.with(|failures| failures.borrow_mut().clear());
}

/// Answer every class call with `status` from now on (a provider failure), or
/// serve normally again with zero.
pub(crate) fn set_failure(status: c_int) {
    FAILURE.with(|failure| failure.set(status));
}

/// Serve a header of `size` bytes from the next refresh on: a peer's resize.
pub(crate) fn set_size(size: u64) {
    SIZE.with(|value| value.set(size));
}

/// Serve `parent` (spec and overlap) from the next refresh on; `None` is a
/// peer's flatten or parent detach.
pub(crate) fn set_parent(parent: Option<(rustyrbd::ParentSpec, u64)>) {
    PARENT.with(|value| *value.borrow_mut() = parent);
}

/// Serve the SnapContext `ids` (descending) from the next refresh on: a
/// peer's snapshot create or remove.
pub(crate) fn set_snapshots(ids: Vec<u64>) {
    SNAPSHOTS.with(|value| *value.borrow_mut() = ids);
}

/// Change the served feature word without clearing the recorded calls.
pub(crate) fn set_features(features: u64) {
    FEATURES.with(|value| value.set(features));
}

/// The recorded `(object, method)` class calls in submission order.
pub(crate) fn class_calls() -> Vec<(Vec<u8>, Vec<u8>)> {
    CLASS_CALLS.with(|calls| calls.borrow().clone())
}

/// The recorded plain object writes in submission order.
pub(crate) fn object_writes() -> Vec<Vec<u8>> {
    OBJECT_WRITES.with(|writes| writes.borrow().clone())
}

/// The recorded asynchronous object writes in submission order: object name,
/// object offset and payload.
pub(crate) fn aio_writes() -> Vec<AioWrite> {
    AIO_WRITES.with(|writes| writes.borrow().clone())
}

struct FakeCall {
    method: Vec<u8>,
    input: Vec<u8>,
    output: *mut c_char,
    capacity: usize,
    used: *mut usize,
    rval: *mut i32,
    allocated: bool,
}

unsafe extern "C" fn create() -> *mut c_void {
    Box::into_raw(Box::new(Vec::<FakeCall>::new())).cast()
}

unsafe extern "C" fn release(handle: *mut c_void) {
    unsafe { drop(Box::from_raw(handle.cast::<Vec<FakeCall>>())) };
}

unsafe extern "C" fn exec_user_buf(
    handle: *mut c_void,
    class: *const c_char,
    method: *const c_char,
    input: *const c_char,
    length: usize,
    output: *mut c_char,
    capacity: usize,
    used: *mut usize,
    rval: *mut i32,
) {
    let input = if length == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(input.cast(), length) }
    };
    let class = unsafe { CStr::from_ptr(class) };
    let method = unsafe { CStr::from_ptr(method) };
    record(class.to_bytes(), method.to_bytes());
    unsafe { &mut *handle.cast::<Vec<FakeCall>>() }.push(FakeCall {
        method: method.to_bytes().to_vec(),
        input: input.to_vec(),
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
    let input = if length == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(input.cast(), length) }
    };
    let class = unsafe { CStr::from_ptr(class) };
    let method = unsafe { CStr::from_ptr(method) };
    record(class.to_bytes(), method.to_bytes());
    unsafe { &mut *handle.cast::<Vec<FakeCall>>() }.push(FakeCall {
        method: method.to_bytes().to_vec(),
        input: input.to_vec(),
        output: output.cast::<c_char>(),
        capacity: 0,
        used,
        rval,
        allocated: true,
    });
}

unsafe extern "C" fn buffer_free(pointer: *mut c_char) {
    if !pointer.is_null() {
        unsafe { libc::free(pointer.cast()) };
    }
}

fn record(class: &[u8], method: &[u8]) {
    CLASS_CALLS.with(|calls| calls.borrow_mut().push((class.to_vec(), method.to_vec())));
}

fn header_reply(read_only: bool) -> Vec<u8> {
    let features = FEATURES.with(Cell::get);
    let mask = if read_only {
        READ_ONLY_MASK
    } else {
        WRITABLE_MASK
    };
    let mut reply = Vec::with_capacity(16);
    reply.extend_from_slice(&features.to_le_bytes());
    reply.extend_from_slice(&(features & mask).to_le_bytes());
    reply
}

fn header_outputs(read_only: bool) -> Vec<Vec<u8>> {
    let mut size = vec![ORDER];
    size.extend_from_slice(&SIZE.with(Cell::get).to_le_bytes());
    let mut prefix = (PREFIX.len() as u32).to_le_bytes().to_vec();
    prefix.extend_from_slice(PREFIX);
    vec![
        size,
        header_reply(read_only),
        prefix,
        (-1i64).to_le_bytes().to_vec(),
    ]
}

fn envelope(body: &[u8]) -> Vec<u8> {
    let mut value = vec![1, 1];
    value.extend_from_slice(&(body.len() as u32).to_le_bytes());
    value.extend_from_slice(body);
    value
}

fn head_outputs() -> Vec<Vec<u8>> {
    let served = PARENT.with(|parent| parent.borrow().clone());
    let (pool, namespace, image_id, snapshot_id) =
        served
            .as_ref()
            .map_or((-1i64, &[][..], &[][..], opwire::NOSNAP), |(spec, _)| {
                (
                    spec.pool,
                    spec.namespace.as_slice(),
                    spec.image_id.as_slice(),
                    spec.snapshot_id,
                )
            });
    let mut parent = pool.to_le_bytes().to_vec();
    parent.extend_from_slice(&(namespace.len() as u32).to_le_bytes());
    parent.extend_from_slice(namespace);
    parent.extend_from_slice(&(image_id.len() as u32).to_le_bytes());
    parent.extend_from_slice(image_id);
    parent.extend_from_slice(&snapshot_id.to_le_bytes());
    let overlap = served.as_ref().map_or_else(
        || vec![0],
        |(_, overlap)| {
            let mut value = vec![1];
            value.extend_from_slice(&overlap.to_le_bytes());
            value
        },
    );
    let mut group = (-1i64).to_le_bytes().to_vec();
    group.extend_from_slice(&0u32.to_le_bytes());
    let ids = SNAPSHOTS.with(|snapshots| snapshots.borrow().clone());
    let mut snapcontext = ids.first().copied().unwrap_or(0).to_le_bytes().to_vec();
    snapcontext.extend_from_slice(&(ids.len() as u32).to_le_bytes());
    for id in &ids {
        snapcontext.extend_from_slice(&id.to_le_bytes());
    }
    vec![
        0u64.to_le_bytes().to_vec(),
        snapcontext,
        envelope(&parent),
        overlap,
        envelope(&group),
    ]
}

unsafe extern "C" fn operate(
    handle: *mut c_void,
    _: *mut c_void,
    object: *const c_char,
    flags: i32,
) -> i32 {
    let calls = unsafe { &mut *handle.cast::<Vec<FakeCall>>() };
    let object = unsafe { CStr::from_ptr(object) }.to_bytes();
    if flags != 0 {
        return -libc::EINVAL;
    }
    let failure = FAILURE.with(Cell::get);
    if failure != 0 {
        return failure;
    }
    let outputs: Vec<Vec<u8>> = if object == b"rbd_header.image1"
        && calls.len() == 4
        && calls[0].method == b"get_size"
    {
        let expected = [
            b"get_size".as_slice(),
            b"get_features",
            b"get_object_prefix",
            b"get_data_pool",
        ];
        if calls
            .iter()
            .zip(expected)
            .any(|(call, method)| call.method != method)
            || calls[0].input.as_slice() != opwire::NOSNAP.to_le_bytes()
            || !calls[1]
                .input
                .starts_with(opwire::NOSNAP.to_le_bytes().as_slice())
            || calls[1].input.len() != 9
            || !calls[2].input.is_empty()
            || !calls[3].input.is_empty()
        {
            return -libc::EINVAL;
        }
        header_outputs(calls[1].input[8] != 0)
    } else if object == b"rbd_header.image1"
        && calls.len() == 1
        && calls[0].method == b"get_features"
    {
        if calls[0].input.len() != 9
            || !calls[0]
                .input
                .starts_with(opwire::NOSNAP.to_le_bytes().as_slice())
        {
            return -libc::EINVAL;
        }
        vec![header_reply(calls[0].input[8] != 0)]
    } else if object == b"rbd_header.image1" && calls.len() == 5 {
        let expected = [
            b"get_flags".as_slice(),
            b"get_snapcontext",
            b"parent_get",
            b"parent_overlap_get",
            b"image_group_get",
        ];
        if calls
            .iter()
            .zip(expected)
            .any(|(call, method)| call.method != method)
        {
            return -libc::EINVAL;
        }
        head_outputs()
    } else if object == b"rbd_directory" && calls.len() == 1 && calls[0].method == b"dir_get_name" {
        let mut name = 4u32.to_le_bytes().to_vec();
        name.extend_from_slice(b"disk");
        vec![name]
    } else {
        return -libc::ENOENT;
    };
    for (call, output) in calls.iter_mut().zip(outputs) {
        if !call.allocated && output.len() > call.capacity {
            return -libc::ERANGE;
        }
        unsafe {
            if call.allocated {
                let pointer = if output.is_empty() {
                    ptr::null_mut()
                } else {
                    let pointer = libc::malloc(output.len()).cast::<c_char>();
                    if pointer.is_null() {
                        return -libc::ENOMEM;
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
        }
    }
    0
}

unsafe extern "C" fn last_version(_: *mut c_void) -> u64 {
    37
}

unsafe extern "C" fn read(
    _: *mut c_void,
    object: *const c_char,
    buffer: *mut c_char,
    length: usize,
    offset: u64,
) -> i32 {
    let object = unsafe { CStr::from_ptr(object) }.to_bytes();
    if let Some(status) = OBJECT_FAILURES.with(|failures| failures.borrow().get(object).copied()) {
        return status;
    }
    OBJECTS.with(|objects| {
        let objects = objects.borrow();
        let Some(bytes) = objects.get(object) else {
            return -libc::ENOENT;
        };
        let Ok(start) = usize::try_from(offset) else {
            return -libc::EOVERFLOW;
        };
        if start >= bytes.len() {
            return 0;
        }
        let count = (bytes.len() - start).min(length);
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr().add(start).cast(), buffer, count);
        }
        count as i32
    })
}

/// Serve `bytes` as the data object `name` (an empty store is absent).
pub(crate) fn set_object(name: &[u8], bytes: Vec<u8>) {
    OBJECTS.with(|objects| {
        objects.borrow_mut().insert(name.to_vec(), bytes);
    });
}

/// Answer every read of the data object `name` with `status` from now on, as a
/// provider that cannot serve the object.
pub(crate) fn set_object_failure(name: &[u8], status: c_int) {
    OBJECT_FAILURES.with(|failures| {
        failures.borrow_mut().insert(name.to_vec(), status);
    });
}

/// Hold this thread's asynchronous completions instead of running them inside
/// the submission call, so a test can deliver them in its own order: a
/// provider may complete the object reads of one image read in any order.
pub(crate) fn hold_completions() -> HeldCompletions {
    let already = HOLD_COMPLETIONS.with(|hold| hold.replace(true));
    assert!(!already, "this thread already holds its completions");
    HELD_COMPLETIONS.with(|held| held.borrow_mut().clear());
    HeldCompletions
}

/// The completions the fake provider held instead of running them.
pub(crate) struct HeldCompletions;

impl HeldCompletions {
    /// The number of completions submitted and not delivered yet.
    pub(crate) fn count(&self) -> usize {
        HELD_COMPLETIONS.with(|held| held.borrow().len())
    }

    /// Run every held completion once, in reverse submission order.
    pub(crate) fn deliver_reversed(&self) {
        while let Some(completion) = HELD_COMPLETIONS.with(|held| held.borrow_mut().pop()) {
            unsafe { deliver(completion) };
        }
    }
}

impl Drop for HeldCompletions {
    /// A completion left held would hang the operation it belongs to, and its
    /// read would never settle. Releasing the leftovers cannot complete the
    /// operation, so a test that forgets a delivery fails on its own wait; the
    /// hold itself never survives into the next test on this thread.
    fn drop(&mut self) {
        let leftover = HELD_COMPLETIONS.with(|held| std::mem::take(&mut *held.borrow_mut()));
        for completion in leftover {
            unsafe { aio_release(completion) };
        }
        HOLD_COMPLETIONS.with(|hold| hold.set(false));
    }
}

/// Forget every served data object.
pub(crate) fn clear_objects() {
    OBJECTS.with(|objects| objects.borrow_mut().clear());
    OBJECT_FAILURES.with(|failures| failures.borrow_mut().clear());
}

/// The bytes the provider serves for the data object `name`.
pub(crate) fn object(name: &[u8]) -> Option<Vec<u8>> {
    OBJECTS.with(|objects| objects.borrow().get(name).cloned())
}

unsafe extern "C" fn write(
    _: *mut c_void,
    object: *const c_char,
    _: *const c_char,
    _: usize,
    _: u64,
) -> i32 {
    let object = unsafe { CStr::from_ptr(object) }.to_bytes().to_vec();
    OBJECT_WRITES.with(|writes| writes.borrow_mut().push(object));
    0
}

unsafe extern "C" fn set_write_context(_: *mut c_void, _: u64, _: *mut u64, _: i32) -> i32 {
    0
}

/// The write-lane context selection of the fake provider: a recorded no-op.
pub(crate) unsafe extern "C" fn write_context(
    io: *mut c_void,
    sequence: u64,
    ids: *mut u64,
    count: i32,
) -> c_int {
    unsafe { set_write_context(io, sequence, ids, count) }
}

unsafe extern "C" fn set_namespace(_: *mut c_void, _: *const c_char) {}

/// The local cluster configuration of the fake provider: the options the
/// writable writer's refresh and blocklist capture read.
unsafe extern "C" fn conf_get(
    _: *mut c_void,
    key: *const c_char,
    value: *mut c_char,
    capacity: usize,
) -> i32 {
    let key = unsafe { CStr::from_ptr(key) }.to_bytes();
    let reply: &[u8] = match key {
        b"rbd_blocklist_on_break_lock" => b"true",
        b"rbd_blocklist_expire_seconds" => b"0",
        b"rbd_discard_granularity_bytes" => b"0",
        b"rbd_skip_partial_discard" => b"true",
        b"rbd_auto_exclusive_lock_until_manual_request" => b"true",
        _ => return -libc::ENOENT,
    };
    if reply.len() + 1 > capacity {
        return -libc::ENAMETOOLONG;
    }
    unsafe {
        ptr::copy_nonoverlapping(reply.as_ptr().cast(), value, reply.len());
        value.add(reply.len()).write(0);
    }
    0
}

fn read_fns() -> ReadFns {
    ReadFns {
        create,
        release,
        exec_user_buf,
        exec_allocated,
        buffer_free,
        operate,
        last_version,
    }
}

/// One fake asynchronous provider completion: the adapter's callback and arg,
/// invoked inline by the submission.
struct FakeCompletion {
    callback: super::AioCallback,
    arg: *mut c_void,
    result: c_int,
}

unsafe extern "C" fn aio_create(
    arg: *mut c_void,
    callback: super::AioCallback,
    _: super::AioCallback,
    out: *mut *mut c_void,
) -> c_int {
    unsafe {
        out.write(
            Box::into_raw(Box::new(FakeCompletion {
                callback,
                arg,
                result: 0,
            }))
            .cast(),
        );
    }
    0
}

unsafe extern "C" fn aio_read(
    io: *mut c_void,
    object: *const c_char,
    completion: *mut c_void,
    buffer: *mut c_char,
    length: usize,
    offset: u64,
) -> c_int {
    let result = unsafe { read(io, object, buffer, length, offset) };
    let completion = unsafe { &mut *completion.cast::<FakeCompletion>() };
    completion.result = result;
    if HOLD_COMPLETIONS.with(Cell::get) {
        HELD_COMPLETIONS.with(|held| held.borrow_mut().push(completion as *mut _ as *mut c_void));
    } else {
        unsafe { deliver(completion as *mut _ as *mut c_void) };
    }
    0
}

/// Run one fake completion's adapter callback once.
unsafe fn deliver(completion: *mut c_void) {
    let completion = unsafe { &mut *completion.cast::<FakeCompletion>() };
    if let Some(callback) = completion.callback {
        unsafe { callback(completion as *mut _ as *mut c_void, completion.arg) };
    }
}

/// An asynchronous object write: the copied payload lands in the served image
/// at its raw object offset, so a later read sees the written bytes.
#[cfg(feature = "experimental-write")]
unsafe extern "C" fn aio_write(
    _: *mut c_void,
    object: *const c_char,
    completion: *mut c_void,
    bytes: *const c_char,
    length: usize,
    offset: u64,
) -> c_int {
    let object = unsafe { CStr::from_ptr(object) }.to_bytes().to_vec();
    let payload = unsafe { std::slice::from_raw_parts(bytes.cast::<u8>(), length) };
    let Ok(start) = usize::try_from(offset) else {
        return -libc::EOVERFLOW;
    };
    let Some(end) = start.checked_add(payload.len()) else {
        return -libc::EOVERFLOW;
    };
    OBJECTS.with(|objects| {
        let mut objects = objects.borrow_mut();
        let stored = objects.entry(object.clone()).or_default();
        if stored.len() < end {
            stored.resize(end, 0);
        }
        stored[start..end].copy_from_slice(payload);
    });
    let payload = payload.to_vec();
    OBJECT_WRITES.with(|writes| writes.borrow_mut().push(object.clone()));
    AIO_WRITES.with(|writes| writes.borrow_mut().push((object, offset, payload)));
    let completion = unsafe { &mut *completion.cast::<FakeCompletion>() };
    completion.result = 0;
    if let Some(callback) = completion.callback {
        unsafe { callback(completion as *mut _ as *mut c_void, completion.arg) };
    }
    0
}

unsafe extern "C" fn aio_result(completion: *mut c_void) -> c_int {
    unsafe { (*completion.cast::<FakeCompletion>()).result }
}

unsafe extern "C" fn aio_release(completion: *mut c_void) {
    unsafe { drop(Box::from_raw(completion.cast::<FakeCompletion>())) };
}

/// The fake provider pair serving the `image1` header in pool 7, namespace
/// `ns`. Data objects come from [`set_object`]; the sparse read of an
/// encrypted read is the same served object.
pub(crate) fn pair() -> RadosContextPair {
    #[cfg(all(
        feature = "experimental-open",
        target_os = "linux",
        target_env = "gnu",
        target_pointer_width = "64"
    ))]
    let sparse_provider = {
        let slot = std::sync::OnceLock::new();
        assert!(
            slot.set(Ok(super::sparse_read::SparseProvider::fixture(read)))
                .is_ok()
        );
        std::sync::Arc::new(slot)
    };
    let aio = super::RadosAioFns {
        create: aio_create,
        read: aio_read,
        #[cfg(feature = "experimental-write")]
        write: aio_write,
        #[cfg(feature = "experimental-write")]
        writev: None,
        readv: None,
        result: aio_result,
        release: aio_release,
    };
    RadosContextPair {
        owner: ContextOwner {
            fns: super::RadosFns {
                read,
                #[cfg(feature = "experimental-write")]
                write,
                #[cfg(feature = "experimental-write")]
                set_write_context,
                #[cfg(all(feature = "experimental-aio", feature = "experimental-write"))]
                aio,
                set_namespace,
                conf_get,
                ..generic_fns()
            },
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
        sparse_provider,
    }
}
