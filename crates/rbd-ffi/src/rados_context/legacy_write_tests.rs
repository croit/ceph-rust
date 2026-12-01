// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! WP-5 S4 fake-provider tests for the format-1 writable head source
//! (doc/spec/rustyrbd/ffi-format1-image.md "Writable open" and "Data writes",
//! gap-plan-briefs/WP-5.md stage S4):
//!
//! - a name without a `rbd_id.<name>` object is detected as format 1;
//! - the legacy head observation installs the v1 SnapContext from `snap_list`,
//!   and a data write targets the `<prefix>.%012x` object carrying it;
//! - a snapshot view is clipped to the snapshot size, not the head size;
//! - a header-update notify re-runs the v1 refresh and the writer picks up
//!   the new size/snapshot set;
//! - the legacy watch target is `<name>.rbd` (never `rbd_header.<name>`);
//! - the head source is the single format decision point at open/refresh.
//!
//! The discard planning row (whole/tail/interior, `rbd_skip_partial_discard`
//! and granularity) is tested in `flat_writer.rs` on the featureless v1
//! layout. The watch registration (fail-closed) and the data I/O commit need
//! the provider watch/write-op symbols that are absent from the unit test
//! process; those are covered by the live `format1-write-data` gate.

use super::class_read::ReadFns;
use super::{ContextOwner, RadosContextPair, Symbols};
use std::cell::RefCell;
use std::ffi::{CStr, c_char, c_void};
use std::ptr;

unsafe extern "C" {
    fn malloc(size: usize) -> *mut c_void;
    fn free(pointer: *mut c_void);
}

const NAME: &[u8] = b"legacy";
const PREFIX: &[u8] = b"rb.9.8.7";
const OBJECT_SIZE: u64 = 4 << 20;

/// Every object name the fake provider saw, in order.
#[derive(Clone, Default)]
struct Events {
    objects: Vec<Vec<u8>>,
    /// Every class call the fake provider saw: the object and the method.
    calls: Vec<(Vec<u8>, Vec<u8>)>,
}

/// One plain write the fake provider saw: the ioctx pointer, the object name,
/// the bytes and the offset.
#[derive(Clone)]
struct WriteRecord {
    io: *const c_void,
    object: Vec<u8>,
    bytes: Vec<u8>,
    offset: u64,
}

/// Every `set_write_context` the fake provider saw: the ioctx pointer. The
/// header commit must never select a context on the metadata ioctx.
#[derive(Clone)]
struct ContextRecord {
    io: *const c_void,
}

thread_local! {
    static EVENTS: RefCell<Events> = const {
        RefCell::new(Events {
            objects: Vec::new(),
            calls: Vec::new(),
        })
    };
    /// Fake `conf_get` values; an absent key answers `-ENOENT`.
    static CONFIG: RefCell<Vec<(Vec<u8>, Vec<u8>)>> = const { RefCell::new(Vec::new()) };
    /// The `<name>.rbd` header bytes the fake provider serves; a header-update
    /// notify swaps in a newer header before the refresh re-reads it.
    static HEADER_BYTES: RefCell<Vec<u8>> = RefCell::new(legacy_header_bytes());
    /// The `snap_list` class reply the fake provider serves.
    static SNAP_LIST_BYTES: RefCell<Vec<u8>> = RefCell::new(legacy_snap_list_output());
    /// The `migration_get` class reply the fake provider serves.
    static MIGRATION_RECORD: RefCell<Vec<u8>> = RefCell::new(migration_record_bytes());
    /// The `migration_get` status the fake answers; `0` serves the record.
    static MIGRATION_STATUS: RefCell<i32> = const { RefCell::new(0) };
    /// Every plain write the fake provider saw.
    static WRITES: RefCell<Vec<WriteRecord>> = const { RefCell::new(Vec::new()) };
    /// Every write-context selection the fake provider saw.
    static CONTEXTS: RefCell<Vec<ContextRecord>> = const { RefCell::new(Vec::new()) };
    /// The WP-5 S5 fault injection: when set, the header WRITE answers a
    /// failure (the crash point after the trim, before the header write).
    static WRITE_FAIL: RefCell<bool> = const { RefCell::new(false) };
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
    HEADER_BYTES.with(|header| *header.borrow_mut() = legacy_header_bytes());
    SNAP_LIST_BYTES.with(|snap_list| *snap_list.borrow_mut() = legacy_snap_list_output());
    MIGRATION_RECORD.with(|record| *record.borrow_mut() = migration_record_bytes());
    MIGRATION_STATUS.with(|status| *status.borrow_mut() = 0);
    WRITES.with(|writes| writes.borrow_mut().clear());
    CONTEXTS.with(|contexts| contexts.borrow_mut().clear());
    WRITE_FAIL.with(|fail| *fail.borrow_mut() = false);
}

fn record(object: &[u8]) {
    with_events(|events| events.objects.push(object.to_vec()));
}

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

/// A 112-byte format-1 header: order 22, size `2 * OBJECT_SIZE`, two
/// snapshots `s1` (id 3, size 1 object) and `s2` (id 7, size 2 objects),
/// block prefix `rb.9.8.7`.
fn legacy_header_bytes() -> Vec<u8> {
    let mut bytes = vec![0u8; rustyrbd::LEGACY_HEADER_FIXED_BYTES];
    bytes[..34].copy_from_slice(rustyrbd::RBD_HEADER_TEXT);
    bytes[40..48].copy_from_slice(PREFIX);
    bytes[76] = 22;
    bytes[80..88].copy_from_slice(&(2 * OBJECT_SIZE).to_le_bytes());
    bytes[88..96].copy_from_slice(&7u64.to_le_bytes());
    bytes[96..100].copy_from_slice(&2u32.to_le_bytes());
    // `s2\0s1\0` is 6 name bytes.
    bytes[104..112].copy_from_slice(&6u64.to_le_bytes());
    // Newest-first records: s2 (id 7, 2 objects), s1 (id 3, 1 object).
    bytes.extend_from_slice(&7u64.to_le_bytes());
    bytes.extend_from_slice(&(2 * OBJECT_SIZE).to_le_bytes());
    bytes.extend_from_slice(&3u64.to_le_bytes());
    bytes.extend_from_slice(&OBJECT_SIZE.to_le_bytes());
    bytes.extend_from_slice(b"s2\0s1\0");
    bytes
}

/// A three-object (12 MiB) format-1 header: the initial state of the WP-5 S5
/// resize tests, before the shrink to two objects.
fn three_object_header_bytes() -> Vec<u8> {
    let mut bytes = legacy_header_bytes();
    bytes[80..88].copy_from_slice(&(3 * OBJECT_SIZE).to_le_bytes());
    bytes
}

/// The same header with the migration marker in its 34-byte text slot: a
/// format-1 migration source. Only those bytes differ (spec "Migration
/// marker").
fn marked_header_bytes() -> Vec<u8> {
    let mut bytes = legacy_header_bytes();
    bytes[..34].copy_from_slice(rustyrbd::legacy_header_magic(true));
    bytes
}

/// The `migration_get` reply of the marker header above: a SRC record with the
/// empty format-1 image ID.
fn migration_record_bytes() -> Vec<u8> {
    use crate::image_api::migration::{
        MIGRATION_HEADER_TYPE_SRC, MIGRATION_STATE_PREPARING, MIRROR_IMAGE_MODE_JOURNAL,
        MigrationSpec, enc_migration_spec,
    };
    enc_migration_spec(&MigrationSpec {
        header_type: MIGRATION_HEADER_TYPE_SRC,
        pool_id: 7,
        pool_namespace: b"ns".to_vec(),
        image_name: NAME.to_vec(),
        image_id: Vec::new(),
        snap_seqs: Vec::new(),
        overlap: 2 * OBJECT_SIZE,
        flatten: true,
        mirroring: false,
        state: MIGRATION_STATE_PREPARING,
        state_description: Vec::new(),
        mirror_image_mode: MIRROR_IMAGE_MODE_JOURNAL,
        source_spec: Vec::new(),
    })
    .expect("encode the v1 SRC record")
}

/// The `rbd.snap_list` reply for the two snapshots above: seq 7, then per
/// snapshot `{id, image_size, string name}`; ids descending [7, 3].
fn legacy_snap_list_output() -> Vec<u8> {
    let mut reply = Vec::new();
    reply.extend_from_slice(&7u64.to_le_bytes());
    reply.extend_from_slice(&2u32.to_le_bytes());
    reply.extend_from_slice(&7u64.to_le_bytes());
    reply.extend_from_slice(&(2 * OBJECT_SIZE).to_le_bytes());
    reply.extend_from_slice(&2u32.to_le_bytes());
    reply.extend_from_slice(b"s2");
    reply.extend_from_slice(&3u64.to_le_bytes());
    reply.extend_from_slice(&OBJECT_SIZE.to_le_bytes());
    reply.extend_from_slice(&2u32.to_le_bytes());
    reply.extend_from_slice(b"s1");
    reply
}

/// A header grown to three objects with a new snapshot `s3` (id 9) added: the
/// state a peer's resize + snapshot create publishes through a header-update
/// notify.
fn updated_header_bytes() -> Vec<u8> {
    let mut bytes = vec![0u8; rustyrbd::LEGACY_HEADER_FIXED_BYTES];
    bytes[..34].copy_from_slice(rustyrbd::RBD_HEADER_TEXT);
    bytes[40..48].copy_from_slice(PREFIX);
    bytes[76] = 22;
    bytes[80..88].copy_from_slice(&(3 * OBJECT_SIZE).to_le_bytes());
    bytes[88..96].copy_from_slice(&9u64.to_le_bytes());
    bytes[96..100].copy_from_slice(&3u32.to_le_bytes());
    // `s3\0s2\0s1\0` is 9 name bytes.
    bytes[104..112].copy_from_slice(&9u64.to_le_bytes());
    // Newest-first records: s3 (id 9), s2 (id 7), s1 (id 3).
    bytes.extend_from_slice(&9u64.to_le_bytes());
    bytes.extend_from_slice(&(3 * OBJECT_SIZE).to_le_bytes());
    bytes.extend_from_slice(&7u64.to_le_bytes());
    bytes.extend_from_slice(&(2 * OBJECT_SIZE).to_le_bytes());
    bytes.extend_from_slice(&3u64.to_le_bytes());
    bytes.extend_from_slice(&OBJECT_SIZE.to_le_bytes());
    bytes.extend_from_slice(b"s3\0s2\0s1\0");
    bytes
}

/// The `rbd.snap_list` reply for the grown header: seq 9, ids descending
/// [9, 7, 3].
fn updated_snap_list_output() -> Vec<u8> {
    let mut reply = Vec::new();
    reply.extend_from_slice(&9u64.to_le_bytes());
    reply.extend_from_slice(&3u32.to_le_bytes());
    reply.extend_from_slice(&9u64.to_le_bytes());
    reply.extend_from_slice(&(3 * OBJECT_SIZE).to_le_bytes());
    reply.extend_from_slice(&2u32.to_le_bytes());
    reply.extend_from_slice(b"s3");
    reply.extend_from_slice(&7u64.to_le_bytes());
    reply.extend_from_slice(&(2 * OBJECT_SIZE).to_le_bytes());
    reply.extend_from_slice(&2u32.to_le_bytes());
    reply.extend_from_slice(b"s2");
    reply.extend_from_slice(&3u64.to_le_bytes());
    reply.extend_from_slice(&OBJECT_SIZE.to_le_bytes());
    reply.extend_from_slice(&2u32.to_le_bytes());
    reply.extend_from_slice(b"s1");
    reply
}

/// The fake class-read endpoint: a v1 pool answers `get_id` with `-ENOENT` and
/// the header `snap_list`/`migration_get` with the pinned replies; anything
/// else is `-ENOENT`.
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
    record(&object);
    let calls = unsafe { &mut *handle.cast::<Vec<FakeCall>>() };
    let first = calls.first().map(|call| call.method.clone());
    with_events(|events| {
        if let Some(method) = &first {
            events.calls.push((object.clone(), method.clone()));
        }
    });
    let outputs: Option<Vec<Vec<u8>>> = match (object.as_slice(), first.as_deref(), calls.len()) {
        (b"rbd_directory", Some(b"get_id"), 1) => return -2,
        (b"legacy.rbd", Some(b"snap_list"), 1) => Some(vec![
            SNAP_LIST_BYTES.with(|snap_list| snap_list.borrow().clone()),
        ]),
        (b"legacy.rbd" | b"rbd_header.abcd", Some(b"migration_get"), 1) => {
            let status = MIGRATION_STATUS.with(|status| *status.borrow());
            if status != 0 {
                return status;
            }
            Some(vec![
                MIGRATION_RECORD.with(|record| record.borrow().clone()),
            ])
        }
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
    record(&object);
    if object != [NAME, b".rbd"].concat() {
        return -libc::ENOENT;
    }
    let bytes = HEADER_BYTES.with(|header| header.borrow().clone());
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

unsafe extern "C" fn set_namespace_rec(_: *mut c_void, _: *const c_char) {}

/// The fake `rados_stat`: `<name>.rbd` exists, every other object is absent.
/// This is the format-1 detection of the writable open and of the migration
/// fallback (`legacy_header_present`).
unsafe extern "C" fn stat_legacy(
    _: *mut c_void,
    object: *const c_char,
    size: *mut u64,
    _: *mut libc::time_t,
) -> i32 {
    let object = cstr(object);
    record(&object);
    if object == [NAME, b".rbd"].concat() {
        unsafe { size.write(1) };
        0
    } else {
        -libc::ENOENT
    }
}

/// The injected `rados_write` fake: records the ioctx, object, bytes and
/// offset of every plain write. The header WRITE is also recorded in the
/// shared WP-5 S5 op sequence; a set `WRITE_FAIL` answers a failure (the
/// crash point) and leaves the header unchanged, while a success applies the
/// bytes to the served header.
unsafe extern "C" fn write_rec(
    io: *mut c_void,
    object: *const c_char,
    data: *const c_char,
    length: usize,
    offset: u64,
) -> i32 {
    let object = cstr(object);
    let bytes = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), length) }.to_vec();
    WRITES.with(|writes| {
        writes.borrow_mut().push(WriteRecord {
            io: io as *const c_void,
            object: object.clone(),
            bytes: bytes.clone(),
            offset,
        })
    });
    let fail = WRITE_FAIL.with(|fail| *fail.borrow());
    if fail {
        return -libc::EIO;
    }
    // The committed header WRITE is recorded in the shared WP-5 S5 op sequence
    // and applied to the served header bytes (a plain range write).
    super::write_data::test_ops::record_header_write(&object, offset, &bytes);
    HEADER_BYTES.with(|header| {
        let mut header = header.borrow_mut();
        let start = offset as usize;
        let end = start + length;
        if header.len() < end {
            header.resize(end, 0);
        }
        header[start..end].copy_from_slice(&bytes);
    });
    0
}

/// The injected `rados_set_write_context` fake: records the ioctx of every
/// context selection and answers success.
unsafe extern "C" fn set_write_context_rec(
    io: *mut c_void,
    _sequence: u64,
    _ids: *mut u64,
    _count: i32,
) -> i32 {
    CONTEXTS.with(|contexts| {
        contexts.borrow_mut().push(ContextRecord {
            io: io as *const c_void,
        })
    });
    0
}

fn pair() -> RadosContextPair {
    let mut fns = super::tests::fns();
    fns.read = read_legacy;
    fns.set_namespace = set_namespace_rec;
    fns.conf_get = conf_get_rec;
    fns.write = write_rec;
    fns.set_write_context = set_write_context_rec;
    fns.stat = stat_legacy;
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

#[test]
fn a_v1_name_has_no_id_object_and_reads_the_legacy_header() {
    reset();
    let mut contexts = pair();
    // The v2 ID probe is absent for a format-1 name: the writable open takes
    // the legacy branch (write path addendum, "Writable open").
    assert_eq!(
        contexts.observe_image_id(NAME),
        Err(super::class_read::ClassReadError::Remote(-libc::ENOENT))
    );
    let legacy = contexts
        .observe_legacy_head(NAME)
        .expect("legacy head observation");
    // The v1 SnapContext comes from `snap_list`: seq 7, ids descending [7, 3].
    assert_eq!(legacy.head.header().order, 22);
    assert_eq!(legacy.head.header().size, 2 * OBJECT_SIZE);
    assert_eq!(legacy.head.header().features, 0);
    assert_eq!(legacy.head.header().object_prefix, PREFIX);
    assert_eq!(legacy.head.header().data_pool_id, -1);
    assert_eq!(legacy.head.snap_context().sequence, 7);
    assert_eq!(legacy.head.snap_context().ids, vec![7, 3]);
    // Both snapshots are USER snapshots with their stored size.
    assert_eq!(legacy.snapshots.len(), 2);
    assert!(
        legacy
            .snapshots
            .iter()
            .all(|snapshot| snapshot.namespace == rustyrbd::SnapshotNamespace::User)
    );
    // The header object is the watch target, and no `rbd_header.<name>` is read.
    let events = EVENTS.with(|events| events.borrow().clone());
    assert!(events.objects.contains(&[NAME, b".rbd"].concat()));
    assert!(
        !events
            .objects
            .iter()
            .any(|object| object.starts_with(b"rbd_header."))
    );
}

#[test]
fn the_legacy_layout_emits_twelve_hex_object_names() {
    reset();
    let mut contexts = pair();
    let legacy = contexts.observe_legacy_head(NAME).expect("legacy head");
    let layout = rustyrbd::ImageLayout::from_header(legacy.head.header())
        .expect("layout")
        .with_legacy_object_names();
    let mut name = Vec::new();
    layout.write_object_name(0, &mut name);
    assert_eq!(
        name,
        format!(
            "{}.000000000000",
            String::from_utf8(PREFIX.to_vec()).unwrap()
        )
        .as_bytes()
        .to_vec()
    );
    name.clear();
    layout.write_object_name(1, &mut name);
    assert_eq!(
        name,
        format!(
            "{}.000000000001",
            String::from_utf8(PREFIX.to_vec()).unwrap()
        )
        .as_bytes()
        .to_vec()
    );
    name.clear();
    layout.write_object_name(4095, &mut name);
    assert_eq!(
        name,
        format!(
            "{}.000000000fff",
            String::from_utf8(PREFIX.to_vec()).unwrap()
        )
        .as_bytes()
        .to_vec()
    );
    // The format-2 default keeps 16 hex digits.
    let v2 = rustyrbd::ImageLayout::from_header(legacy.head.header()).expect("layout");
    let mut v2_name = Vec::new();
    v2.write_object_name(0, &mut v2_name);
    assert_eq!(
        v2_name,
        format!(
            "{}.0000000000000000",
            String::from_utf8(PREFIX.to_vec()).unwrap()
        )
        .as_bytes()
        .to_vec()
    );
}

#[test]
fn the_legacy_watch_target_is_the_name_header_object() {
    // The head source derives its name from the watched `<name>.rbd` object by
    // stripping the suffix; the v2 source derives its ID from the
    // `rbd_header.<id>` prefix. This is the single open/refresh decision.
    assert_eq!(
        [NAME, b".rbd"].concat().as_slice().strip_suffix(b".rbd"),
        Some(NAME)
    );
    let v2_object: &[u8] = b"rbd_header.image1";
    assert_eq!(
        v2_object.strip_prefix(b"rbd_header."),
        Some(b"image1" as &[u8])
    );
    assert_eq!(v2_object.strip_suffix(b".rbd"), None);
}

#[test]
fn a_data_write_targets_the_legacy_object_with_the_v1_snap_context() {
    reset();
    let mut contexts = pair();
    let legacy = contexts.observe_legacy_head(NAME).expect("legacy head");
    let layout = rustyrbd::ImageLayout::from_header(legacy.head.header())
        .expect("layout")
        .with_legacy_object_names();
    // A write into the second object targets the 12-hex legacy object name.
    let extent = layout
        .first_extent(OBJECT_SIZE, 1)
        .expect("extent in object 1");
    assert_eq!(extent.object_number, 1);
    let mut name = Vec::new();
    layout.write_object_name(extent.object_number, &mut name);
    assert_eq!(name, b"rb.9.8.7.000000000001");
    // Every data op carries the v1 SnapContext from `snap_list`.
    assert_eq!(legacy.head.snap_context().sequence, 7);
    assert_eq!(legacy.head.snap_context().ids, vec![7, 3]);
}

#[test]
fn a_snapshot_view_is_clipped_to_the_snapshot_size_not_the_head() {
    reset();
    let mut contexts = pair();
    let legacy = contexts.observe_legacy_head(NAME).expect("legacy head");
    // The head spans two objects; snapshot s1 (id 3) spans one.
    let head_layout = rustyrbd::ImageLayout::from_header(legacy.head.header())
        .expect("head layout")
        .with_legacy_object_names();
    assert_eq!(head_layout.image_size(), 2 * OBJECT_SIZE);
    let s1 = legacy
        .snapshots
        .iter()
        .find(|snapshot| snapshot.id == 3)
        .expect("snapshot s1");
    assert_eq!(s1.image_size, OBJECT_SIZE);
    // The snapshot view is clipped to the snapshot size, not the head size, so
    // a head write beyond it cannot extend the snapshot view.
    let snap_layout = head_layout.with_image_size(s1.image_size);
    assert_eq!(snap_layout.image_size(), OBJECT_SIZE);
    assert_eq!(snap_layout.object_count(), 1);
    assert_eq!(snap_layout.first_extent(OBJECT_SIZE, 1), None);
}

#[test]
fn a_header_update_notify_reruns_the_v1_refresh() {
    reset();
    let mut contexts = pair();
    // The initial v1 refresh reads the header and the old snapshot list.
    let initial = contexts.observe_legacy_head(NAME).expect("initial refresh");
    assert_eq!(initial.head.header().size, 2 * OBJECT_SIZE);
    assert_eq!(initial.head.snap_context().ids, vec![7, 3]);
    // A peer resize + snapshot create publishes a new header; the header-update
    // notify re-runs the v1 refresh, which re-reads `<name>.rbd` and `snap_list`.
    HEADER_BYTES.with(|header| *header.borrow_mut() = updated_header_bytes());
    SNAP_LIST_BYTES.with(|snap_list| *snap_list.borrow_mut() = updated_snap_list_output());
    let refreshed = contexts
        .observe_legacy_head(NAME)
        .expect("refresh after notify");
    assert_eq!(refreshed.head.header().size, 3 * OBJECT_SIZE);
    assert_eq!(refreshed.head.snap_context().ids, vec![9, 7, 3]);
    // The writer's refreshed layout picks up the new size and object count.
    let layout = rustyrbd::ImageLayout::from_header(refreshed.head.header())
        .expect("refreshed layout")
        .with_legacy_object_names();
    assert_eq!(layout.image_size(), 3 * OBJECT_SIZE);
    assert_eq!(layout.object_count(), 3);
    assert_eq!(
        layout
            .first_extent(3 * OBJECT_SIZE - 1, 1)
            .expect("last byte")
            .object_number,
        2
    );
}

#[test]
fn a_legacy_head_admits_only_the_operations_of_its_addendum_rows() {
    use super::AdminOp;
    // The single administrative-mutation admission (WP-5 S4/S9): every admin
    // entry resolves its writer through `ImageHandle::admin_writer(op)` with
    // its own operation, and the forwarded executor calls
    // `FlatImageWriter::admin_admission(op)`; both consult this one table.
    // A V2 head proceeds for every operation.
    for op in [
        AdminOp::MetadataSet,
        AdminOp::MetadataRemove,
        AdminOp::Sparsify,
        AdminOp::UpdateFeatures,
        AdminOp::Flatten,
        AdminOp::RebuildObjectMap,
        AdminOp::CheckObjectMap,
        AdminOp::SnapProtect,
        AdminOp::SnapUnprotect,
        AdminOp::SnapCreate,
        AdminOp::SnapRemove,
        AdminOp::SnapRename,
        AdminOp::SnapRollback,
        AdminOp::SnapSetLimit,
        AdminOp::Resize,
        AdminOp::ImageRename,
        AdminOp::Migrate,
        AdminOp::Lock,
        AdminOp::EncryptionFormat,
        AdminOp::EncryptionLoad,
        AdminOp::MirrorImageEnableJournal,
        AdminOp::MirrorImageEnableSnapshot,
        AdminOp::MirrorImageDisable,
        AdminOp::MirrorImagePromote,
        AdminOp::MirrorImageDemote,
        AdminOp::MirrorImageResync,
        AdminOp::MirrorImageCreateSnapshot,
    ] {
        assert_eq!(
            super::HeadSource::V2.admin_admission(op),
            super::AdminAdmission::Proceed,
            "{op:?}"
        );
    }
    // Implemented for format 1: the class calls on `<name>.rbd`, the
    // snapshot mutations (S6), the per-object `rbd.sparsify` and the resize
    // header WRITE (S5).
    for op in [
        AdminOp::MetadataSet,
        AdminOp::MetadataRemove,
        AdminOp::Sparsify,
        AdminOp::Resize,
        AdminOp::SnapCreate,
        AdminOp::SnapRemove,
        AdminOp::SnapRename,
        AdminOp::SnapRollback,
        AdminOp::SnapSetLimit,
    ] {
        assert_eq!(
            super::HeadSource::Legacy.admin_admission(op),
            super::AdminAdmission::Proceed,
            "{op:?}"
        );
    }
    // Check rows the shared path already answers in stock order (flatten
    // -EINVAL, rebuild -EINVAL, protect -ENOSYS, unprotect -ENOENT/-EINVAL,
    // managed locks -EINVAL) and the OPEN-3 encryption path.
    for op in [
        AdminOp::Flatten,
        AdminOp::RebuildObjectMap,
        AdminOp::SnapProtect,
        AdminOp::SnapUnprotect,
        AdminOp::Lock,
        AdminOp::EncryptionFormat,
        AdminOp::EncryptionLoad,
    ] {
        assert_eq!(
            super::HeadSource::Legacy.admin_admission(op),
            super::AdminAdmission::Proceed,
            "{op:?}"
        );
    }
    // Rows implemented for format 1 as well: the v1 rename (WP-5 S7) and the
    // migration lifecycle of a v1 source (WP-7 S4). A v1 head has no managed
    // lock, so the shared driver takes its local route.
    for op in [AdminOp::ImageRename, AdminOp::Migrate] {
        assert_eq!(
            super::HeadSource::Legacy.admin_admission(op),
            super::AdminAdmission::Proceed,
            "{op:?}"
        );
    }
    // The check rows with a constant stock errno: `rbd_update_features`
    // (-EINVAL) and `check_object_map`, whose OBJECT_MAP feature check runs
    // before the refresh and the read-only check (cxx-abi.md step 1), so a v1
    // image is `-EINVAL` even on a read-only handle.
    assert_eq!(
        super::HeadSource::Legacy.admin_admission(AdminOp::UpdateFeatures),
        super::AdminAdmission::Answer(-libc::EINVAL)
    );
    assert_eq!(
        super::HeadSource::Legacy.admin_admission(AdminOp::CheckObjectMap),
        super::AdminAdmission::Answer(-libc::EINVAL)
    );
    // OPEN-2 rows: measured against classic by the `format1-admin` live gate.
    for op in [
        AdminOp::MirrorImageEnableJournal,
        AdminOp::MirrorImagePromote,
        AdminOp::MirrorImageDemote,
        AdminOp::MirrorImageResync,
        AdminOp::MirrorImageCreateSnapshot,
    ] {
        assert_eq!(
            super::HeadSource::Legacy.admin_admission(op),
            super::AdminAdmission::Answer(-libc::EINVAL),
            "{op:?}"
        );
    }
    // OPEN-2 rows measured against classic v21.2.0: the snapshot-mode enable
    // fails on the empty image ID, disable is a success no-op.
    assert_eq!(
        super::HeadSource::Legacy.admin_admission(AdminOp::MirrorImageEnableSnapshot),
        super::AdminAdmission::Answer(-libc::ENOENT)
    );
    assert_eq!(
        super::HeadSource::Legacy.admin_admission(AdminOp::MirrorImageDisable),
        super::AdminAdmission::Answer(0)
    );
}

#[test]
fn a_v1_header_class_call_targets_the_name_header_object() {
    // The header-object rule of the addendum's common v1 rules: a format-1
    // header class call (the S9 metadata rows) targets `<name>.rbd`, never
    // `rbd_header.<name>` (a v1 image has no v2 ID and that object does not
    // exist). A format-2 head keeps `rbd_header.<image_id>`.
    assert_eq!(
        super::HeadSource::Legacy
            .header_object(NAME)
            .expect("legacy header object")
            .to_bytes(),
        b"legacy.rbd"
    );
    assert_eq!(
        super::HeadSource::V2
            .header_object(b"0a1b2c")
            .expect("v2 header object")
            .to_bytes(),
        b"rbd_header.0a1b2c"
    );
    // A name with an interior NUL cannot name an object.
    assert_eq!(
        super::HeadSource::Legacy.header_object(b"a\0b"),
        Err(-libc::EINVAL)
    );
}

#[test]
fn the_s9_v1_mutations_are_the_class_calls_of_the_addendum() {
    use super::AdminOp;
    // The two implemented S9 rows are admitted and the shared commit paths
    // produce the addendum's ops: `metadata_set`/`metadata_remove` on
    // `<name>.rbd` (payload = the pinned metadata class input) and one
    // `rbd.sparsify` per legacy data object under the v1 SnapContext.
    assert_eq!(
        super::HeadSource::Legacy.admin_admission(AdminOp::MetadataSet),
        super::AdminAdmission::Proceed
    );
    assert_eq!(
        super::HeadSource::Legacy.admin_admission(AdminOp::MetadataRemove),
        super::AdminAdmission::Proceed
    );
    assert_eq!(
        super::HeadSource::Legacy.admin_admission(AdminOp::Sparsify),
        super::AdminAdmission::Proceed
    );
    // Sparsify iterates the objects of the v1 layout, each named with twelve
    // hex digits and carrying the SnapContext from `snap_list`.
    reset();
    let mut contexts = pair();
    let legacy = contexts.observe_legacy_head(NAME).expect("legacy head");
    let layout = rustyrbd::ImageLayout::from_header(legacy.head.header())
        .expect("layout")
        .with_legacy_object_names();
    assert_eq!(layout.object_count(), 2);
    for number in 0..layout.object_count() {
        let mut name = Vec::new();
        layout.write_object_name(number, &mut name);
        assert_eq!(name, format!("rb.9.8.7.{number:012x}").into_bytes());
    }
    assert_eq!(legacy.head.snap_context().ids, vec![7, 3]);
}

#[test]
fn a_legacy_resize_header_commit_is_one_write_at_offset_80() {
    // WP-5 S5: the format-1 resize header commit is a plain WRITE of the
    // little-endian image-size field at offset 80 of `<name>.rbd` on the
    // metadata ioctx (spec "Resize": no class call, no version assert). It is
    // exactly one write, and it carries an empty SnapContext (the metadata
    // ioctx never selects one).
    reset();
    let contexts = pair();
    let metadata = contexts.owner.metadata;
    let object = std::ffi::CString::new([NAME, b".rbd"].concat()).expect("header object name");
    const NEW_SIZE: u64 = 3 * OBJECT_SIZE;
    assert_eq!(contexts.write_legacy_resize_header(&object, NEW_SIZE), 0);
    // Exactly one plain write, on the metadata ioctx, at offset 80.
    let writes = WRITES.with(|writes| writes.borrow().clone());
    assert_eq!(writes.len(), 1, "exactly one header write");
    assert!(
        std::ptr::eq(writes[0].io, metadata),
        "the header write is on the metadata ioctx"
    );
    assert_eq!(writes[0].object, [NAME, b".rbd"].concat());
    assert_eq!(writes[0].offset, 80);
    assert_eq!(writes[0].bytes, NEW_SIZE.to_le_bytes());
    // No class call and no write-context selection on the metadata ioctx.
    let events = EVENTS.with(|events| events.borrow().clone());
    assert!(
        events
            .objects
            .iter()
            .all(|object| !object.starts_with(b"rbd_header.")),
        "no v2 header class call"
    );
    assert!(
        !events.objects.contains(&[NAME, b".rbd"].concat()),
        "no class call on the legacy header"
    );
    let contexts_selected = CONTEXTS.with(|contexts| contexts.borrow().clone());
    assert!(
        contexts_selected
            .iter()
            .all(|record| !std::ptr::eq(record.io, metadata)),
        "the header write carries an empty SnapContext"
    );
}

/// The WP-5 S5 test writer of a three-object (12 MiB) format-1 head: a test
/// watch and write lane (both recording into `write_data::test_ops`), the v1
/// SnapContext from `snap_list` and the 12-hex legacy layout.
fn legacy_resize_writer() -> std::sync::Mutex<crate::flat_writer::FlatImageWriter> {
    const TOKEN: usize = 1;
    let contexts = pair();
    let watch = crate::rados_context::HeaderWatch::for_test_healthy(
        &contexts,
        "legacy.rbd",
        crate::rados_context::HeadSource::Legacy,
        TOKEN,
    );
    let lane = crate::rados_context::WriteLane::for_test(set_write_context_rec, TOKEN);
    let head = rustyrbd::HeadObservation::assemble(rustyrbd::HeadInputs {
        header: rustyrbd::Versioned {
            value: rustyrbd::ImageHeader {
                order: 22,
                size: 3 * OBJECT_SIZE,
                features: 0,
                incompatible_features: 0,
                object_prefix: PREFIX.to_vec(),
                data_pool_id: -1,
            },
            user_version: 1,
        },
        snap_context: rustyrbd::Versioned {
            value: rustyrbd::ImageSnapContext {
                sequence: 7,
                ids: vec![7, 3],
            },
            user_version: 1,
        },
        flags: rustyrbd::Versioned {
            value: 0,
            user_version: 1,
        },
        parent: rustyrbd::Versioned {
            value: None,
            user_version: 1,
        },
        parent_overlap: rustyrbd::Versioned {
            value: None,
            user_version: 1,
        },
        group: rustyrbd::Versioned {
            value: None,
            user_version: 1,
        },
        stripe: None,
        op_features: None,
    })
    .expect("v1 head observation");
    let observed = crate::rados_context::ImageHeadObservation {
        image_id: NAME.to_vec(),
        head,
    };
    let layout = rustyrbd::ImageLayout::from_header(observed.head.header())
        .expect("v1 layout")
        .with_legacy_object_names();
    let writer = crate::flat_writer::FlatImageWriter::for_test_legacy_resize(
        contexts,
        watch,
        lane,
        observed,
        std::sync::Arc::new(layout),
    );
    std::sync::Mutex::new(writer)
}

fn trim_op(number: u64, action: &'static str) -> crate::rados_context::write_data::test_ops::Op {
    crate::rados_context::write_data::test_ops::Op::Trim {
        object: format!(
            "{}.{number:012x}",
            String::from_utf8(PREFIX.to_vec()).unwrap()
        )
        .into_bytes(),
        action,
        pieces: 0,
    }
}

fn header_write_op(size: u64) -> crate::rados_context::write_data::test_ops::Op {
    crate::rados_context::write_data::test_ops::Op::HeaderWrite {
        object: [NAME, b".rbd"].concat(),
        offset: 80,
        bytes: size.to_le_bytes().to_vec(),
    }
}

#[test]
fn a_legacy_shrink_trims_the_data_objects_before_the_header_write() {
    // WP-5 S5: a shrink of a format-1 head issues the data-object trim ops
    // BEFORE the header WRITE at offset 80 (spec "Resize": trim, then ONE op on
    // `<name>.rbd`). The ordered op sequence must be [trim, header write]; a
    // reversed order fails this assertion.
    reset();
    crate::rados_context::write_data::test_ops::reset();
    let writer = legacy_resize_writer();
    let result = crate::flat_writer::FlatImageWriter::commit_retained_resize(
        &writer,
        2 * OBJECT_SIZE,
        true,
        None,
        |_, _| Ok(()),
        |_, _| 0,
    );
    assert!(result.is_ok(), "the shrink commits");
    let ops = crate::rados_context::write_data::test_ops::OPS.with(|ops| ops.borrow().clone());
    assert_eq!(
        ops,
        vec![trim_op(2, "remove"), header_write_op(2 * OBJECT_SIZE)],
        "the trim of object 2 precedes the single header WRITE"
    );
}

#[test]
fn a_legacy_shrink_crash_after_trim_keeps_the_old_size_and_a_rerun_completes() {
    // WP-5 S5: a crash after the trim and before the header WRITE leaves the
    // old size in the header with zeros in the trimmed range (the trim already
    // committed). A rerun of the same resize completes and commits the new
    // size; no extra objects remain beyond the expected set.
    reset();
    crate::rados_context::write_data::test_ops::reset();
    // The served header starts at three objects (12 MiB).
    HEADER_BYTES.with(|header| *header.borrow_mut() = three_object_header_bytes());
    let writer = legacy_resize_writer();
    // Inject the failure: the header WRITE answers -EIO after the trim.
    WRITE_FAIL.with(|fail| *fail.borrow_mut() = true);
    let crashed = crate::flat_writer::FlatImageWriter::commit_retained_resize(
        &writer,
        2 * OBJECT_SIZE,
        true,
        None,
        |_, _| Ok(()),
        |_, _| 0,
    );
    assert_eq!(
        crashed.as_ref().err(),
        Some(&-libc::EIO),
        "the header write fails"
    );
    // The trim committed (object 2 removed) but the header write did not:
    // the ordered sequence holds only the trim, and the served header still
    // shows the old size.
    let ops = crate::rados_context::write_data::test_ops::OPS.with(|ops| ops.borrow().clone());
    assert_eq!(ops, vec![trim_op(2, "remove")], "only the trim committed");
    let header_size =
        u64::from_le_bytes(HEADER_BYTES.with(|header| header.borrow()[80..88].try_into().unwrap()));
    assert_eq!(
        header_size,
        3 * OBJECT_SIZE,
        "the header keeps the old size"
    );
    // Rerun the same resize: it trims (idempotent) and commits the new size.
    WRITE_FAIL.with(|fail| *fail.borrow_mut() = false);
    crate::rados_context::write_data::test_ops::reset();
    let rerun = crate::flat_writer::FlatImageWriter::commit_retained_resize(
        &writer,
        2 * OBJECT_SIZE,
        true,
        None,
        |_, _| Ok(()),
        |_, _| 0,
    );
    assert!(rerun.is_ok(), "the rerun completes");
    let ops = crate::rados_context::write_data::test_ops::OPS.with(|ops| ops.borrow().clone());
    assert_eq!(
        ops,
        vec![trim_op(2, "remove"), header_write_op(2 * OBJECT_SIZE)],
        "the rerun trims then commits the header"
    );
    let header_size =
        u64::from_le_bytes(HEADER_BYTES.with(|header| header.borrow()[80..88].try_into().unwrap()));
    assert_eq!(
        header_size,
        2 * OBJECT_SIZE,
        "the header shows the new size"
    );
}

/// The format-1 reference of the fake image: `<name>.rbd`, no ID.
fn v1_image() -> rustyrbd::migration_terminal::ImageRef {
    rustyrbd::migration_terminal::ImageRef {
        name: NAME.to_vec(),
        format: rustyrbd::migration_terminal::ImageFormat::V1,
        ..Default::default()
    }
}

fn class_calls() -> Vec<(Vec<u8>, Vec<u8>)> {
    EVENTS.with(|events| events.borrow().calls.clone())
}

#[test]
fn an_ordinary_header_reads_no_migration_record() {
    reset();
    let mut contexts = pair();
    let legacy = contexts.observe_legacy_head(NAME).expect("legacy head");
    assert!(!legacy.migrating);
    assert!(
        !class_calls()
            .iter()
            .any(|(_, method)| method == b"migration_get"),
        "an ordinary header has no record to read"
    );
}

#[test]
fn a_marker_header_reads_its_record_from_the_legacy_header_object() {
    reset();
    HEADER_BYTES.with(|header| *header.borrow_mut() = marked_header_bytes());
    let mut contexts = pair();
    let legacy = contexts
        .observe_legacy_head(NAME)
        .expect("marker head observation");
    // The marker replaces only the 34 text bytes: order, size and the snapshot
    // arrays are the ordinary header's.
    assert!(legacy.migrating);
    assert_eq!(legacy.head.header().order, 22);
    assert_eq!(legacy.head.header().size, 2 * OBJECT_SIZE);
    assert_eq!(legacy.head.header().object_prefix, PREFIX);
    assert_eq!(legacy.head.snap_context().ids, vec![7, 3]);
    assert_eq!(legacy.snapshots.len(), 2);
    // The record is read from `<name>.rbd`, never from a v2 header object.
    let calls = class_calls();
    assert!(
        calls.contains(&([NAME, b".rbd"].concat(), b"migration_get".to_vec())),
        "migration_get on the legacy header object: {calls:?}"
    );
    assert!(
        !calls
            .iter()
            .any(|(object, _)| object.starts_with(b"rbd_header.")),
        "no v2 header object is touched"
    );
}

#[test]
fn a_marker_without_a_record_is_eio_and_read_once() {
    // V1-1/D2: the marker and the record key are one atomic class op, so a
    // marker without a record is not a stock state. It is refused `-EIO`
    // instead of being retried (a retry would hang every client that opens the
    // image).
    reset();
    HEADER_BYTES.with(|header| *header.borrow_mut() = marked_header_bytes());
    MIGRATION_STATUS.with(|status| *status.borrow_mut() = -libc::ENOENT);
    let mut contexts = pair();
    assert_eq!(
        contexts.observe_legacy_head(NAME).map(|_| ()),
        Err(crate::rados_context::LegacyObserveError::MigrationRecord(
            -libc::EIO
        ))
    );
    assert_eq!(
        class_calls()
            .iter()
            .filter(|(_, method)| method == b"migration_get")
            .count(),
        1,
        "the refusal is not retried"
    );
}

#[test]
fn a_migration_record_read_failure_keeps_its_errno() {
    reset();
    HEADER_BYTES.with(|header| *header.borrow_mut() = marked_header_bytes());
    MIGRATION_STATUS.with(|status| *status.borrow_mut() = -libc::ENXIO);
    let mut contexts = pair();
    assert_eq!(
        contexts.observe_legacy_head(NAME).map(|_| ()),
        Err(crate::rados_context::LegacyObserveError::MigrationRecord(
            -libc::ENXIO
        ))
    );
}

#[test]
fn a_v1_migration_record_is_addressed_on_the_legacy_header_object() {
    reset();
    let mut contexts = pair();
    let spec = crate::migration_api::read_migration_spec(&mut contexts, &v1_image())
        .expect("v1 record read")
        .expect("v1 record present");
    assert_eq!(
        spec.header_type,
        crate::image_api::migration::MIGRATION_HEADER_TYPE_SRC
    );
    assert!(
        spec.image_id.is_empty(),
        "a format-1 record has no image ID"
    );
    assert_eq!(spec.image_name, NAME);
    assert_eq!(
        class_calls(),
        vec![([NAME, b".rbd"].concat(), b"migration_get".to_vec())],
        "the v1 record call addresses <name>.rbd"
    );
}

#[test]
fn a_v2_migration_record_is_addressed_on_the_id_header_object() {
    reset();
    let mut contexts = pair();
    let spec = crate::migration_api::read_migration_spec(
        &mut contexts,
        &rustyrbd::migration_terminal::ImageRef::by_id(b"abcd"),
    )
    .expect("v2 record read")
    .expect("v2 record present");
    assert_eq!(
        spec.header_type,
        crate::image_api::migration::MIGRATION_HEADER_TYPE_SRC
    );
    assert_eq!(
        class_calls(),
        vec![(b"rbd_header.abcd".to_vec(), b"migration_get".to_vec())],
        "the v2 record call keeps rbd_header.<id>"
    );
}

#[test]
fn migration_get_errnos_map_to_the_record_contract() {
    reset();
    let mut contexts = pair();
    let v1 = v1_image();
    let v2 = rustyrbd::migration_terminal::ImageRef::by_id(b"abcd");
    let read = |contexts: &mut RadosContextPair, image: &rustyrbd::migration_terminal::ImageRef| {
        crate::migration_api::read_migration_spec(contexts, image).map(|spec| spec.is_some())
    };
    // -EINVAL: not migrating (an ordinary v1 header, or a cleared v2
    // MIGRATING feature).
    MIGRATION_STATUS.with(|status| *status.borrow_mut() = -libc::EINVAL);
    assert_eq!(read(&mut contexts, &v1), Ok(false));
    assert_eq!(read(&mut contexts, &v2), Ok(false));
    // -ENOENT: a v2 image has no record; a v1 marker without a record is the
    // unreachable state and is `-EIO` (D2).
    MIGRATION_STATUS.with(|status| *status.borrow_mut() = -libc::ENOENT);
    assert_eq!(read(&mut contexts, &v1), Err(-libc::EIO));
    assert_eq!(read(&mut contexts, &v2), Ok(false));
    // -ENXIO: bad magic or a short header, returned unchanged.
    MIGRATION_STATUS.with(|status| *status.borrow_mut() = -libc::ENXIO);
    assert_eq!(read(&mut contexts, &v1), Err(-libc::ENXIO));
    assert_eq!(read(&mut contexts, &v2), Err(-libc::ENXIO));
}

#[test]
fn a_name_without_an_id_falls_back_to_the_legacy_head_observation() {
    reset();
    let mut contexts = pair();
    let observed = contexts
        .observe_read_only_head_by_name_allocated(NAME)
        .expect("format-1 fallback observation");
    // The observation reports format 1 (the empty-ID encoding is private to
    // `ImageHeadObservation::format`).
    assert_eq!(
        observed.format(),
        rustyrbd::migration_terminal::ImageFormat::V1
    );
    assert_eq!(observed.head.header().features, 0);
    assert_eq!(observed.head.header().order, 22);
    assert_eq!(observed.head.header().size, 2 * OBJECT_SIZE);
    assert_eq!(observed.head.header().object_prefix, PREFIX);
    assert_eq!(observed.head.snap_context().ids, vec![7, 3]);
    // The detection stat'd `<name>.rbd`; no v2 ID or header object was read.
    let events = EVENTS.with(|events| events.borrow().clone());
    assert!(events.objects.contains(&[NAME, b".rbd"].concat()));
    assert!(
        !events
            .objects
            .iter()
            .any(|object| object.starts_with(b"rbd_header."))
    );
}

#[test]
fn the_observation_format_is_the_one_empty_id_rule() {
    reset();
    let mut contexts = pair();
    let legacy = contexts
        .observe_read_only_head_by_name_allocated(NAME)
        .expect("format-1 fallback observation");
    assert_eq!(
        legacy.format(),
        rustyrbd::migration_terminal::ImageFormat::V1
    );
    let resolved = crate::rados_context::ImageHeadObservation {
        image_id: b"abcd".to_vec(),
        head: legacy.head.clone(),
    };
    assert_eq!(
        resolved.format(),
        rustyrbd::migration_terminal::ImageFormat::V2
    );
}

#[test]
fn a_name_with_neither_an_id_nor_a_legacy_header_stays_enoent() {
    reset();
    let mut contexts = pair();
    assert_eq!(
        contexts
            .observe_read_only_head_by_name_allocated(b"absent")
            .map(|_| ()),
        Err(crate::rados_context::ImageHeadObserveError::Read(
            crate::rados_context::ClassReadError::Remote(-libc::ENOENT)
        ))
    );
}

// --- WP-5 S6: format-1 snapshot mutations ---------------------------------
//
// The in-process provider has no class write symbols (the watch/write-op
// entry points load from the dynamic `Symbols`), so the fake class endpoint
// sits at `RadosContextPair::write_metadata_class_object`: it records the
// submitted call and applies it to the served `<name>.rbd` header with the
// cls_rbd.md B.9b semantics. The injected replies are the `-ESTALE`,
// `-EDQUOT`, `-EEXIST` and `-EIO` answers of a real class call; the
// end-to-end proof against a live OSD is the `format1-write` gate (S10).

// The fake OSD state of the format-1 header object: the `snap_limit` key, the
// one-shot class/allocator injections and the served snapshot ID allocator.
thread_local! {
    static SNAP_LIMIT: RefCell<u64> = const { RefCell::new(u64::MAX) };
    /// The status the next class call answers instead of applying the op.
    static CLASS_STATUS: RefCell<Option<i32>> = const { RefCell::new(None) };
    /// The next `snap_add` answers `-ESTALE` once (the create retry).
    static CLASS_STALE: RefCell<bool> = const { RefCell::new(false) };
    /// The status the next pool snapshot ID release answers.
    static RELEASE_STATUS: RefCell<Option<i32>> = const { RefCell::new(None) };
    /// The next allocated self-managed pool snapshot ID. The pool allocator
    /// returns IDs above the header's current `snap_seq` (7).
    static NEXT_SNAP_ID: RefCell<u64> = const { RefCell::new(8) };
}

/// The served `<name>.rbd` header as the class sees it: the fixed 112 bytes,
/// the newest-first snapshot records and the NUL-terminated names.
struct LegacyHeaderModel {
    fixed: Vec<u8>,
    records: Vec<(u64, u64)>,
    names: Vec<Vec<u8>>,
}

impl LegacyHeaderModel {
    fn decode(bytes: &[u8]) -> Result<Self, i32> {
        if bytes.len() < rustyrbd::LEGACY_HEADER_FIXED_BYTES {
            return Err(-libc::EINVAL);
        }
        let fixed = bytes[..rustyrbd::LEGACY_HEADER_FIXED_BYTES].to_vec();
        let count = u32::from_le_bytes(fixed[96..100].try_into().unwrap()) as usize;
        let names_len = u64::from_le_bytes(fixed[104..112].try_into().unwrap()) as usize;
        let records_end = rustyrbd::LEGACY_HEADER_FIXED_BYTES + 16 * count;
        if bytes.len() < records_end + names_len {
            return Err(-libc::EIO);
        }
        let records = (0..count)
            .map(|index| {
                let at = rustyrbd::LEGACY_HEADER_FIXED_BYTES + 16 * index;
                (
                    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()),
                    u64::from_le_bytes(bytes[at + 8..at + 16].try_into().unwrap()),
                )
            })
            .collect();
        let names: Vec<Vec<u8>> = bytes[records_end..records_end + names_len]
            .split(|byte| *byte == 0)
            .filter(|name| !name.is_empty())
            .map(<[u8]>::to_vec)
            .collect();
        if names.len() != count {
            return Err(-libc::EIO);
        }
        Ok(Self {
            fixed,
            records,
            names,
        })
    }

    fn encode(&self) -> Vec<u8> {
        let names_len: usize = self.names.iter().map(|name| name.len() + 1).sum();
        let mut bytes = self.fixed.clone();
        bytes[96..100].copy_from_slice(&(self.records.len() as u32).to_le_bytes());
        bytes[104..112].copy_from_slice(&(names_len as u64).to_le_bytes());
        for (id, size) in &self.records {
            bytes.extend_from_slice(&id.to_le_bytes());
            bytes.extend_from_slice(&size.to_le_bytes());
        }
        for name in &self.names {
            bytes.extend_from_slice(name);
            bytes.push(0);
        }
        bytes
    }

    fn image_size(&self) -> u64 {
        u64::from_le_bytes(self.fixed[80..88].try_into().unwrap())
    }

    fn snap_seq(&self) -> u64 {
        u64::from_le_bytes(self.fixed[88..96].try_into().unwrap())
    }

    fn set_snap_seq(&mut self, sequence: u64) {
        self.fixed[88..96].copy_from_slice(&sequence.to_le_bytes());
    }

    /// The `rbd.snap_list` reply of this header: seq, then per snapshot
    /// `{id, image_size, string name}`, newest first.
    fn snap_list_reply(&self) -> Vec<u8> {
        let mut reply = self.snap_seq().to_le_bytes().to_vec();
        reply.extend_from_slice(&(self.records.len() as u32).to_le_bytes());
        for ((id, size), name) in self.records.iter().zip(&self.names) {
            reply.extend_from_slice(&id.to_le_bytes());
            reply.extend_from_slice(&size.to_le_bytes());
            reply.extend_from_slice(&(name.len() as u32).to_le_bytes());
            reply.extend_from_slice(name);
        }
        reply
    }
}

fn take_u32(payload: &[u8], cursor: &mut usize) -> Result<u32, i32> {
    let end = cursor.checked_add(4).ok_or(-libc::EINVAL)?;
    let value = u32::from_le_bytes(
        payload
            .get(*cursor..end)
            .ok_or(-libc::EINVAL)?
            .try_into()
            .unwrap(),
    );
    *cursor = end;
    Ok(value)
}

fn take_u64(payload: &[u8], cursor: &mut usize) -> Result<u64, i32> {
    let end = cursor.checked_add(8).ok_or(-libc::EINVAL)?;
    let value = u64::from_le_bytes(
        payload
            .get(*cursor..end)
            .ok_or(-libc::EINVAL)?
            .try_into()
            .unwrap(),
    );
    *cursor = end;
    Ok(value)
}

fn take_string<'a>(payload: &'a [u8], cursor: &mut usize) -> Result<&'a [u8], i32> {
    let length = take_u32(payload, cursor)? as usize;
    let end = cursor.checked_add(length).ok_or(-libc::EINVAL)?;
    let value = payload.get(*cursor..end).ok_or(-libc::EINVAL)?;
    *cursor = end;
    Ok(value)
}

fn legacy_snap_add(header: &mut LegacyHeaderModel, payload: &[u8]) -> i32 {
    let mut cursor = 0;
    let Ok(name) = take_string(payload, &mut cursor) else {
        return -libc::EINVAL;
    };
    let Ok(id) = take_u64(payload, &mut cursor) else {
        return -libc::EINVAL;
    };
    if cursor != payload.len() {
        return -libc::EINVAL;
    }
    if CLASS_STALE.with(|stale| stale.replace(false)) {
        return -libc::ESTALE;
    }
    if header.snap_seq() > id {
        return -libc::ESTALE;
    }
    let limit = SNAP_LIMIT.with(|limit| *limit.borrow());
    if header.records.len() as u64 >= limit {
        return -libc::EDQUOT;
    }
    if header.names.iter().any(|existing| existing == name) {
        return -libc::EEXIST;
    }
    let size = header.image_size();
    header.records.insert(0, (id, size));
    header.names.insert(0, name.to_vec());
    header.set_snap_seq(id);
    0
}

fn legacy_snap_remove(header: &mut LegacyHeaderModel, payload: &[u8]) -> i32 {
    let mut cursor = 0;
    let Ok(name) = take_string(payload, &mut cursor) else {
        return -libc::EINVAL;
    };
    if cursor != payload.len() {
        return -libc::EINVAL;
    }
    let Some(index) = header.names.iter().position(|existing| existing == name) else {
        return -libc::ENOENT;
    };
    header.records.remove(index);
    header.names.remove(index);
    0
}

fn legacy_snap_rename(header: &mut LegacyHeaderModel, payload: &[u8]) -> i32 {
    let mut cursor = 0;
    let Ok(id) = take_u64(payload, &mut cursor) else {
        return -libc::EINVAL;
    };
    let Ok(destination) = take_string(payload, &mut cursor) else {
        return -libc::EINVAL;
    };
    if cursor != payload.len() {
        return -libc::EINVAL;
    }
    if header.names.iter().any(|name| name == destination) {
        return -libc::EEXIST;
    }
    let Some(index) = header.records.iter().position(|(record, _)| *record == id) else {
        return -libc::ENOENT;
    };
    header.names[index] = destination.to_vec();
    0
}

fn legacy_snapshot_set_limit(header: &LegacyHeaderModel, payload: &[u8]) -> i32 {
    let Ok(limit) = <[u8; 8]>::try_from(payload) else {
        return -libc::EINVAL;
    };
    let limit = u64::from_le_bytes(limit);
    if limit < header.records.len() as u64 {
        return -libc::ERANGE;
    }
    SNAP_LIMIT.with(|stored| *stored.borrow_mut() = limit);
    0
}

/// The fake `rbd` class endpoint of the format-1 header object.
fn s6_class(object: &[u8], method: &[u8], payload: &[u8]) -> i32 {
    if object != [NAME, b".rbd"].concat() {
        return -libc::ENOENT;
    }
    if let Some(status) = CLASS_STATUS.with(|status| status.borrow_mut().take()) {
        return status;
    }
    let served = HEADER_BYTES.with(|bytes| bytes.borrow().clone());
    let mut header = match LegacyHeaderModel::decode(&served) {
        Ok(header) => header,
        Err(status) => return status,
    };
    let status = if method == b"snap_add".as_slice() {
        legacy_snap_add(&mut header, payload)
    } else if method == b"snap_remove".as_slice() {
        legacy_snap_remove(&mut header, payload)
    } else if method == b"snap_rename".as_slice() {
        legacy_snap_rename(&mut header, payload)
    } else if method == b"snapshot_set_limit".as_slice() {
        return legacy_snapshot_set_limit(&header, payload);
    } else {
        return -libc::EOPNOTSUPP;
    };
    if status == 0 {
        let reply = header.snap_list_reply();
        let bytes = header.encode();
        SNAP_LIST_BYTES.with(|snap_list| *snap_list.borrow_mut() = reply);
        HEADER_BYTES.with(|stored| *stored.borrow_mut() = bytes);
    }
    status
}

unsafe extern "C" fn create_snapshot_rec(_: *mut c_void, id: *mut u64) -> i32 {
    let next = NEXT_SNAP_ID.with(|next| {
        let mut next = next.borrow_mut();
        let id = *next;
        *next += 1;
        id
    });
    super::write_data::test_ops::record_snapshot_allocate(next);
    unsafe { id.write(next) };
    0
}

unsafe extern "C" fn remove_snapshot_rec(_: *mut c_void, id: u64) -> i32 {
    super::write_data::test_ops::record_snapshot_release(id);
    RELEASE_STATUS
        .with(|status| status.borrow_mut().take())
        .unwrap_or(0)
}

/// The S6 fake provider: the S4/S5 pair plus the self-managed snapshot ID
/// allocator/releaser and the format-1 class endpoint.
fn s6_pair() -> RadosContextPair {
    let mut pair = pair();
    pair.owner.fns.create_snapshot = create_snapshot_rec;
    pair.owner.fns.remove_snapshot = remove_snapshot_rec;
    super::write_data::test_ops::install_class_handler(s6_class);
    pair
}

/// The S6 test writer: a three-object (12 MiB) format-1 head with the old
/// snapshots `s2` (id 7, two objects) and `s1` (id 3, one object).
fn legacy_snapshot_writer() -> std::sync::Mutex<crate::flat_writer::FlatImageWriter> {
    const TOKEN: usize = 1;
    let contexts = s6_pair();
    let watch = crate::rados_context::HeaderWatch::for_test_healthy(
        &contexts,
        "legacy.rbd",
        crate::rados_context::HeadSource::Legacy,
        TOKEN,
    );
    let lane = crate::rados_context::WriteLane::for_test(set_write_context_rec, TOKEN);
    let head = rustyrbd::HeadObservation::assemble(rustyrbd::HeadInputs {
        header: rustyrbd::Versioned {
            value: rustyrbd::ImageHeader {
                order: 22,
                size: 3 * OBJECT_SIZE,
                features: 0,
                incompatible_features: 0,
                object_prefix: PREFIX.to_vec(),
                data_pool_id: -1,
            },
            user_version: 1,
        },
        snap_context: rustyrbd::Versioned {
            value: rustyrbd::ImageSnapContext {
                sequence: 7,
                ids: vec![7, 3],
            },
            user_version: 1,
        },
        flags: rustyrbd::Versioned {
            value: 0,
            user_version: 1,
        },
        parent: rustyrbd::Versioned {
            value: None,
            user_version: 1,
        },
        parent_overlap: rustyrbd::Versioned {
            value: None,
            user_version: 1,
        },
        group: rustyrbd::Versioned {
            value: None,
            user_version: 1,
        },
        stripe: None,
        op_features: None,
    })
    .expect("v1 head observation");
    let observed = crate::rados_context::ImageHeadObservation {
        image_id: NAME.to_vec(),
        head,
    };
    let layout = rustyrbd::ImageLayout::from_header(observed.head.header())
        .expect("v1 layout")
        .with_legacy_object_names();
    let writer = crate::flat_writer::FlatImageWriter::for_test_legacy_resize(
        contexts,
        watch,
        lane,
        observed,
        std::sync::Arc::new(layout),
    );
    std::sync::Mutex::new(writer)
}

fn s6_reset() {
    reset();
    // The S6 rows start on a three-object head; the served header carries the
    // same `s2`/`s1` snapshot list.
    HEADER_BYTES.with(|header| *header.borrow_mut() = three_object_header_bytes());
    super::write_data::test_ops::reset();
    SNAP_LIMIT.with(|limit| *limit.borrow_mut() = u64::MAX);
    CLASS_STATUS.with(|status| *status.borrow_mut() = None);
    CLASS_STALE.with(|stale| *stale.borrow_mut() = false);
    RELEASE_STATUS.with(|status| *status.borrow_mut() = None);
    NEXT_SNAP_ID.with(|next| *next.borrow_mut() = 8);
}

fn s6_ops() -> Vec<super::write_data::test_ops::Op> {
    super::write_data::test_ops::OPS.with(|ops| ops.borrow().clone())
}

fn class_call(method: &[u8], payload: Vec<u8>) -> super::write_data::test_ops::Op {
    super::write_data::test_ops::Op::ClassCall {
        object: [NAME, b".rbd"].concat(),
        method: method.to_vec(),
        payload,
    }
}

fn snap_add_payload(name: &[u8], id: u64) -> Vec<u8> {
    let mut payload = (name.len() as u32).to_le_bytes().to_vec();
    payload.extend_from_slice(name);
    payload.extend_from_slice(&id.to_le_bytes());
    payload
}

fn string_payload(name: &[u8]) -> Vec<u8> {
    let mut payload = (name.len() as u32).to_le_bytes().to_vec();
    payload.extend_from_slice(name);
    payload
}

fn header_bytes() -> Vec<u8> {
    HEADER_BYTES.with(|bytes| bytes.borrow().clone())
}

fn header_model() -> LegacyHeaderModel {
    LegacyHeaderModel::decode(&header_bytes()).expect("a decodable served header")
}

fn with_writer<T>(
    writer: &std::sync::Mutex<crate::flat_writer::FlatImageWriter>,
    f: impl FnOnce(&mut crate::flat_writer::FlatImageWriter) -> T,
) -> T {
    let mut writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
    f(&mut writer)
}

#[test]
fn a_legacy_snapshot_create_allocates_then_adds_the_header_record() {
    // Spec "Snapshot create": allocate a self-managed snapshot ID, then class
    // `rbd.snap_add` in `string name, u64 id` on `<name>.rbd`. The stored
    // snapshot size is the header's size at class time.
    s6_reset();
    let writer = legacy_snapshot_writer();
    let update = with_writer(&writer, |writer| writer.commit_create_snapshot(b"s3"))
        .expect("the format-1 create commits");
    assert_eq!(update.finish(|| 0), 0);
    assert_eq!(
        s6_ops(),
        vec![
            super::write_data::test_ops::Op::SnapshotAllocate { id: 8 },
            class_call(b"snap_add", snap_add_payload(b"s3", 8)),
        ],
        "the pool snapshot ID is allocated before the header record is added"
    );
    // The served header is the byte-exact B.9b layout: the new record is
    // newest-first, the count/names_len grow and snap_seq becomes the new ID.
    let model = header_model();
    assert_eq!(model.snap_seq(), 8);
    assert_eq!(
        model.records,
        vec![(8, 3 * OBJECT_SIZE), (7, 2 * OBJECT_SIZE), (3, OBJECT_SIZE)]
    );
    assert_eq!(
        model.names,
        vec![b"s3".to_vec(), b"s2".to_vec(), b"s1".to_vec()]
    );
    // The writer refreshed its view: the created snapshot is listed.
    let ids = with_writer(&writer, |writer| {
        writer
            .current()
            .expect("the refreshed v1 head")
            .0
            .snap_context()
            .ids
            .clone()
    });
    assert_eq!(ids, vec![8, 7, 3], "the new snapshot is newest-first");
}

#[test]
fn a_legacy_snapshot_create_estale_retries_with_a_new_id_and_keeps_the_stale_one() {
    // Spec "Snapshot create": `-ESTALE` = allocate a new ID and retry without
    // releasing the stale one (stock). Every attempt allocates a strictly
    // larger ID, so the retry wins as soon as the header accepts it.
    s6_reset();
    CLASS_STALE.with(|stale| *stale.borrow_mut() = true);
    let writer = legacy_snapshot_writer();
    let update = with_writer(&writer, |writer| writer.commit_create_snapshot(b"s3"))
        .expect("the retried create commits");
    assert_eq!(update.finish(|| 0), 0);
    assert_eq!(
        s6_ops(),
        vec![
            super::write_data::test_ops::Op::SnapshotAllocate { id: 8 },
            class_call(b"snap_add", snap_add_payload(b"s3", 8)),
            super::write_data::test_ops::Op::SnapshotAllocate { id: 9 },
            class_call(b"snap_add", snap_add_payload(b"s3", 9)),
        ],
        "the stale ID is never released and the retry allocates a new one"
    );
    let model = header_model();
    assert_eq!(model.snap_seq(), 9);
    assert_eq!(
        model.names,
        vec![b"s3".to_vec(), b"s2".to_vec(), b"s1".to_vec()]
    );
}

#[test]
fn a_rejected_legacy_snapshot_add_releases_the_allocated_id() {
    // Spec "Snapshot create": any error other than `-ESTALE` releases the ID.
    // `-EDQUOT` is the snapshot-limit refusal of the class.
    s6_reset();
    SNAP_LIMIT.with(|limit| *limit.borrow_mut() = 2);
    let writer = legacy_snapshot_writer();
    assert_eq!(
        with_writer(&writer, |writer| writer.commit_create_snapshot(b"s3")).map(|_| ()),
        Err(-libc::EDQUOT)
    );
    assert_eq!(
        s6_ops(),
        vec![
            super::write_data::test_ops::Op::SnapshotAllocate { id: 8 },
            class_call(b"snap_add", snap_add_payload(b"s3", 8)),
            super::write_data::test_ops::Op::SnapshotRelease { id: 8 },
        ],
        "the rejected ID goes back to the allocator"
    );
    // The header is untouched.
    assert_eq!(header_model().names, vec![b"s2".to_vec(), b"s1".to_vec()]);
}

#[test]
fn a_legacy_snapshot_create_refuses_an_existing_name_without_a_class_call() {
    s6_reset();
    let writer = legacy_snapshot_writer();
    assert_eq!(
        with_writer(&writer, |writer| writer.commit_create_snapshot(b"s1")).map(|_| ()),
        Err(-libc::EEXIST)
    );
    assert!(
        s6_ops().is_empty(),
        "the existing name is refused before any allocation or class call"
    );
    assert_eq!(header_model().names, vec![b"s2".to_vec(), b"s1".to_vec()]);
}

#[test]
fn a_legacy_snapshot_remove_removes_the_header_record_before_releasing_the_id() {
    // D2 (lead, 2026-11-09): header removal first, then the pool snapshot ID.
    s6_reset();
    let writer = legacy_snapshot_writer();
    let update = crate::flat_writer::FlatImageWriter::commit_remove_snapshot(&writer, b"s1")
        .expect("the format-1 remove commits");
    assert_eq!(update.finish(|| 0), 0);
    assert_eq!(
        s6_ops(),
        vec![
            class_call(b"snap_remove", string_payload(b"s1")),
            super::write_data::test_ops::Op::SnapshotRelease { id: 3 },
        ],
        "the header record is removed before the ID is released"
    );
    // The remaining header bytes are the untouched s2 record; snap_seq stays.
    let model = header_model();
    assert_eq!(model.snap_seq(), 7);
    assert_eq!(model.records, vec![(7, 2 * OBJECT_SIZE)]);
    assert_eq!(model.names, vec![b"s2".to_vec()]);
    // No v2 stage ran: the only class call is the old-snapshot removal.
    assert!(s6_ops().iter().all(|op| !matches!(
        op,
        super::write_data::test_ops::Op::ClassCall { method, .. }
            if method.as_slice() != b"snap_remove"
    )));
}

#[test]
fn a_legacy_snapshot_remove_keeps_the_id_when_the_header_removal_fails() {
    // D2 crash point: after a failed header removal the snapshot is still
    // listed and its data still exists, so the ID must stay allocated.
    s6_reset();
    let writer = legacy_snapshot_writer();
    CLASS_STATUS.with(|status| *status.borrow_mut() = Some(-libc::EIO));
    assert_eq!(
        crate::flat_writer::FlatImageWriter::commit_remove_snapshot(&writer, b"s1")
            .map(|update| update.finish(|| 0)),
        Ok(-libc::EIO)
    );
    assert_eq!(
        s6_ops(),
        vec![class_call(b"snap_remove", string_payload(b"s1"))],
        "the pool snapshot ID is not released"
    );
    assert_eq!(header_model().names, vec![b"s2".to_vec(), b"s1".to_vec()]);
}

#[test]
fn a_legacy_snapshot_remove_reports_a_release_failure_and_leaks_only_the_id() {
    // D2: a release failure after a successful header removal is a WARNING and
    // a leaked (untrimmed) pool snapshot ID, never a listed snapshot without
    // data. The call succeeds.
    s6_reset();
    let writer = legacy_snapshot_writer();
    RELEASE_STATUS.with(|status| *status.borrow_mut() = Some(-libc::EIO));
    let update = crate::flat_writer::FlatImageWriter::commit_remove_snapshot(&writer, b"s1")
        .expect("the header removal succeeded");
    assert_eq!(update.finish(|| 0), 0);
    assert_eq!(
        s6_ops(),
        vec![
            class_call(b"snap_remove", string_payload(b"s1")),
            super::write_data::test_ops::Op::SnapshotRelease { id: 3 },
        ]
    );
    // The snapshot is no longer listed (no listed snapshot without data).
    assert_eq!(header_model().names, vec![b"s2".to_vec()]);
    // A rerun of the removal reports the unknown name, not a second release.
    super::write_data::test_ops::clear_ops();
    assert_eq!(
        crate::flat_writer::FlatImageWriter::commit_remove_snapshot(&writer, b"s1").map(|_| ()),
        Err(-libc::ENOENT)
    );
    assert!(s6_ops().is_empty());
}

#[test]
fn a_legacy_snapshot_rename_takes_the_id_and_the_destination_string() {
    // Spec "Snapshot rename": class `rbd.snap_rename` in `u64 id, string dst`
    // on `<name>.rbd`; a missing source is `-ENOENT` before the class call and
    // an existing destination name is the class `-EEXIST`.
    s6_reset();
    let writer = legacy_snapshot_writer();
    let mut payload = 3u64.to_le_bytes().to_vec();
    payload.extend_from_slice(&string_payload(b"renamed"));
    let update = with_writer(&writer, |writer| {
        writer.commit_rename_snapshot(b"s1", b"renamed")
    })
    .expect("the format-1 rename commits");
    assert_eq!(update.finish(|| 0), 0);
    assert_eq!(
        s6_ops(),
        vec![class_call(b"snap_rename", payload)],
        "the rename keeps the ID and replaces the name"
    );
    let model = header_model();
    assert_eq!(
        model.records,
        vec![(7, 2 * OBJECT_SIZE), (3, OBJECT_SIZE)],
        "the record order and the ID are retained"
    );
    assert_eq!(model.names, vec![b"s2".to_vec(), b"renamed".to_vec()]);

    // A missing source name is `-ENOENT` without a class call.
    super::write_data::test_ops::clear_ops();
    assert_eq!(
        with_writer(&writer, |writer| writer
            .commit_rename_snapshot(b"absent", b"x"))
        .map(|_| ()),
        Err(-libc::ENOENT)
    );
    assert!(s6_ops().is_empty());
    // A destination name that already exists is the class `-EEXIST`.
    assert_eq!(
        with_writer(&writer, |writer| writer
            .commit_rename_snapshot(b"renamed", b"s2"))
        .map(|_| ()),
        Err(-libc::EEXIST)
    );
    assert_eq!(
        header_model().names,
        vec![b"s2".to_vec(), b"renamed".to_vec()]
    );
}

#[test]
fn a_legacy_snapshot_limit_is_one_class_call_on_the_header_object() {
    // Spec "Snapshot rename and limit": `snapshot_set_limit` on `<name>.rbd`;
    // the v1 branch counts the v1 snapshots and answers `-ERANGE` below it.
    s6_reset();
    let writer = legacy_snapshot_writer();
    with_writer(&writer, |writer| {
        assert_eq!(writer.set_snapshot_limit(2), 0);
        assert_eq!(writer.set_snapshot_limit(1), -libc::ERANGE);
    });
    assert_eq!(
        s6_ops(),
        vec![
            class_call(b"snapshot_set_limit", 2u64.to_le_bytes().to_vec()),
            class_call(b"snapshot_set_limit", 1u64.to_le_bytes().to_vec()),
        ]
    );
    assert_eq!(
        SNAP_LIMIT.with(|limit| *limit.borrow()),
        2,
        "the refused limit is not stored"
    );
}

#[test]
fn a_legacy_snapshot_rollback_resizes_then_rolls_back_every_object_in_order() {
    // Spec "Snapshot rollback": block, resize to the snapshot size (the S5
    // legacy header WRITE), then one data op self-managed ROLLBACK per object
    // below the new head object count; invalidate, notify.
    s6_reset();
    let writer = legacy_snapshot_writer();
    let update = with_writer(&writer, |writer| {
        writer.commit_rollback_snapshot(b"s2", |_, _| 0)
    })
    .expect("the format-1 rollback commits");
    assert_eq!(update.finish(|| 0), 0);
    assert_eq!(
        s6_ops(),
        vec![
            trim_op(2, "remove"),
            header_write_op(2 * OBJECT_SIZE),
            crate::rados_context::write_data::test_ops::Op::Rollback {
                object: b"rb.9.8.7.000000000000".to_vec(),
                snapshot: 7,
            },
            crate::rados_context::write_data::test_ops::Op::Rollback {
                object: b"rb.9.8.7.000000000001".to_vec(),
                snapshot: 7,
            },
        ],
        "the shrink precedes the per-object ROLLBACK of every remaining object"
    );
}

#[test]
fn a_legacy_snapshot_rollback_stops_at_the_first_object_error_and_a_rerun_completes() {
    // Spec "Snapshot rollback": an error stops (partial rollback); a re-run
    // completes. The resize has already committed when the object ops run.
    s6_reset();
    let writer = legacy_snapshot_writer();
    super::write_data::test_ops::fail_next_rollback(-libc::EIO);
    assert_eq!(
        with_writer(&writer, |writer| {
            writer.commit_rollback_snapshot(b"s2", |_, _| 0)
        })
        .map(|_| ()),
        Err(-libc::EIO)
    );
    assert_eq!(
        s6_ops(),
        vec![
            trim_op(2, "remove"),
            header_write_op(2 * OBJECT_SIZE),
            crate::rados_context::write_data::test_ops::Op::Rollback {
                object: b"rb.9.8.7.000000000000".to_vec(),
                snapshot: 7,
            },
        ],
        "the failing object stops the loop before the next object"
    );
    // The resize committed: the header shows the snapshot size.
    assert_eq!(
        u64::from_le_bytes(header_bytes()[80..88].try_into().unwrap()),
        2 * OBJECT_SIZE
    );
    // The rerun finds the head already at the snapshot size and rolls back
    // every object.
    super::write_data::test_ops::clear_ops();
    with_writer(&writer, |writer| {
        writer
            .commit_rollback_snapshot(b"s2", |_, _| 0)
            .expect("the rerun completes")
    });
    assert_eq!(
        s6_ops(),
        vec![
            crate::rados_context::write_data::test_ops::Op::Rollback {
                object: b"rb.9.8.7.000000000000".to_vec(),
                snapshot: 7,
            },
            crate::rados_context::write_data::test_ops::Op::Rollback {
                object: b"rb.9.8.7.000000000001".to_vec(),
                snapshot: 7,
            },
        ]
    );
}

#[test]
fn a_legacy_head_takes_the_old_snapshot_wire_and_the_quiesce_header_object() {
    // The single format decision of the S6 mutations and the quiesce target.
    s6_reset();
    let writer = legacy_snapshot_writer();
    assert_eq!(
        with_writer(&writer, |writer| writer.snapshot_wire()),
        crate::flat_writer::SnapshotWire::Legacy
    );
    let contexts = pair();
    let watch = crate::rados_context::HeaderWatch::for_test_healthy(
        &contexts,
        "legacy.rbd",
        crate::rados_context::HeadSource::Legacy,
        1,
    );
    assert_eq!(watch.header_object().to_bytes(), [NAME, b".rbd"].concat());
}

#[test]
fn the_v1_snapshot_removal_helper_is_shared_with_the_migration_source() {
    // The one format-1 snapshot removal (D2) is addressable by `ImageRef`, so
    // the WP-7 S4 migration-source cleanup reuses it.
    s6_reset();
    let mut contexts = s6_pair();
    let image = rustyrbd::migration_terminal::ImageRef {
        format: rustyrbd::migration_terminal::ImageFormat::V1,
        name: NAME.to_vec(),
        ..Default::default()
    };
    crate::snapshot_remove::remove_legacy_snapshot(&mut contexts, &image, 3, b"s1")
        .expect("the helper removes one v1 snapshot");
    assert_eq!(
        s6_ops(),
        vec![
            class_call(b"snap_remove", string_payload(b"s1")),
            super::write_data::test_ops::Op::SnapshotRelease { id: 3 },
        ]
    );
    assert_eq!(header_model().names, vec![b"s2".to_vec()]);
}
