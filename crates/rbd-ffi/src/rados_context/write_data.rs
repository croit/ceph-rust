// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Independent synchronous data-write lane for a coherent image SnapContext.

use super::{
    ContextError, Destroy, HeaderWatch, RadosContextPair, SetWriteContext, Symbols, WritePermit,
};
use rustyrados::diag;
use rustyrbd::ImageSnapContext;
use std::{
    ffi::{CStr, CString, c_char, c_void},
    ptr,
};

type CreateWriteOp = unsafe extern "C" fn() -> *mut c_void;
type ReleaseWriteOp = unsafe extern "C" fn(*mut c_void);
type WriteOpZero = unsafe extern "C" fn(*mut c_void, u64, u64);
type WriteOpAssertVersion = unsafe extern "C" fn(*mut c_void, u64);
type WriteOpCmpext = unsafe extern "C" fn(*mut c_void, *const c_char, usize, u64, *mut i32);
type WriteOpWrite = unsafe extern "C" fn(*mut c_void, *const c_char, usize, u64);
type WriteOpExec =
    unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char, *const c_char, usize, *mut i32);

/// The ordered op sequence of one format-1 resize, recorded by the fake
/// provider for the WP-5 S5 unit tests: the data-object trim ops (through the
/// write lane) and the header WRITE (through the metadata `rados_write`).
/// Shared by the `legacy_write_tests` module so the trim and the header write
/// land in one ordered list.
#[cfg(test)]
pub(crate) mod test_ops {
    use std::cell::RefCell;

    /// One recorded op of a format-1 resize, snapshot mutation or rollback.
    #[derive(Clone, Debug, PartialEq)]
    pub enum Op {
        /// A data-object trim op: the object name, the action and how many
        /// gather pieces the action appended to the op.
        Trim {
            object: Vec<u8>,
            action: &'static str,
            pieces: usize,
        },
        /// The legacy resize header WRITE: the object, offset and bytes.
        HeaderWrite {
            object: Vec<u8>,
            offset: u64,
            bytes: Vec<u8>,
        },
        /// One class mutation submitted on a metadata object: the object, the
        /// method and the exact payload.
        ClassCall {
            object: Vec<u8>,
            method: Vec<u8>,
            payload: Vec<u8>,
        },
        /// One self-managed pool snapshot ID allocation.
        SnapshotAllocate { id: u64 },
        /// One self-managed pool snapshot ID release.
        SnapshotRelease { id: u64 },
        /// One data-object ROLLBACK to a snapshot ID.
        Rollback { object: Vec<u8>, snapshot: u64 },
    }

    /// The fake class-mutation endpoint of the S6 tests: it receives the
    /// object, the method and the payload and answers the OSD reply. The
    /// in-process provider has no class write symbols, so this handler is the
    /// fake that makes the format-1 snapshot class calls observable.
    pub type ClassHandler = fn(&[u8], &[u8], &[u8]) -> i32;

    thread_local! {
        /// The ordered op sequence of the in-flight format-1 mutation.
        pub static OPS: RefCell<Vec<Op>> = const { RefCell::new(Vec::new()) };
        /// The installed fake class-mutation endpoint, if any.
        static CLASS_HANDLER: RefCell<Option<ClassHandler>> = const { RefCell::new(None) };
        /// The injected failure of the next data-object ROLLBACK.
        static ROLLBACK_FAIL: RefCell<Option<i32>> = const { RefCell::new(None) };
        /// Every submitted data-object op: the object and its steps in order.
        static DATA_OPS: RefCell<Vec<(Vec<u8>, Vec<&'static str>)>> =
            const { RefCell::new(Vec::new()) };
        /// Model every child data object as absent: existence-asserted ops
        /// fail with `-ENOENT`.
        static ABSENT_CHILDREN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// Record one submitted data-object op and answer whether the modelled
    /// child object is absent for an existence-asserted op.
    pub fn record_data_op(object: &[u8], steps: &[&'static str]) -> i32 {
        DATA_OPS.with(|ops| ops.borrow_mut().push((object.to_vec(), steps.to_vec())));
        if ABSENT_CHILDREN.with(std::cell::Cell::get) && steps.contains(&"assert_exists") {
            -libc::ENOENT
        } else {
            0
        }
    }

    /// Take the recorded data-object ops.
    pub fn take_data_ops() -> Vec<(Vec<u8>, Vec<&'static str>)> {
        DATA_OPS.with(|ops| std::mem::take(&mut *ops.borrow_mut()))
    }

    /// Model every child data object as absent (`true`) or present.
    pub fn set_absent_children(absent: bool) {
        ABSENT_CHILDREN.with(|value| value.set(absent));
    }

    /// Record one data-object trim op in the ordered sequence.
    pub fn record_trim(object: &[u8], action: &'static str, pieces: usize) {
        OPS.with(|ops| {
            ops.borrow_mut().push(Op::Trim {
                object: object.to_vec(),
                action,
                pieces,
            })
        });
    }

    /// Record the legacy resize header WRITE in the ordered sequence.
    pub fn record_header_write(object: &[u8], offset: u64, bytes: &[u8]) {
        OPS.with(|ops| {
            ops.borrow_mut().push(Op::HeaderWrite {
                object: object.to_vec(),
                offset,
                bytes: bytes.to_vec(),
            })
        });
    }

    /// Record one self-managed snapshot ID allocation.
    pub fn record_snapshot_allocate(id: u64) {
        OPS.with(|ops| ops.borrow_mut().push(Op::SnapshotAllocate { id }));
    }

    /// Record one self-managed snapshot ID release.
    pub fn record_snapshot_release(id: u64) {
        OPS.with(|ops| ops.borrow_mut().push(Op::SnapshotRelease { id }));
    }

    /// Record one data-object ROLLBACK.
    pub fn record_rollback(object: &[u8], snapshot: u64) {
        OPS.with(|ops| {
            ops.borrow_mut().push(Op::Rollback {
                object: object.to_vec(),
                snapshot,
            })
        });
    }

    /// Make the next data-object ROLLBACK answer `status` instead of success
    /// (the mid-way rollback failure of the S6 tests).
    pub fn fail_next_rollback(status: i32) {
        ROLLBACK_FAIL.with(|failure| *failure.borrow_mut() = Some(status));
    }

    /// Take the injected ROLLBACK failure, if one is armed.
    pub fn take_rollback_failure() -> Option<i32> {
        ROLLBACK_FAIL.with(|failure| failure.borrow_mut().take())
    }

    /// Record a metadata class mutation and answer the installed fake
    /// endpoint, if any. `None` means no fake is installed and the caller must
    /// submit the call to the provider.
    pub fn intercept_class_call(object: &[u8], method: &[u8], payload: &[u8]) -> Option<i32> {
        OPS.with(|ops| {
            ops.borrow_mut().push(Op::ClassCall {
                object: object.to_vec(),
                method: method.to_vec(),
                payload: payload.to_vec(),
            })
        });
        CLASS_HANDLER.with(|handler| {
            handler
                .borrow()
                .as_ref()
                .map(|handler| handler(object, method, payload))
        })
    }

    /// Install the fake class-mutation endpoint.
    pub fn install_class_handler(handler: ClassHandler) {
        CLASS_HANDLER.with(|installed| *installed.borrow_mut() = Some(handler));
    }

    /// Clear the ordered op sequence without touching the installed endpoint.
    pub fn clear_ops() {
        OPS.with(|ops| ops.borrow_mut().clear());
    }

    /// Clear the ordered op sequence and the installed endpoint.
    pub fn reset() {
        OPS.with(|ops| ops.borrow_mut().clear());
        CLASS_HANDLER.with(|handler| *handler.borrow_mut() = None);
        ROLLBACK_FAIL.with(|failure| *failure.borrow_mut() = None);
    }
}

#[cfg(test)]
mod test_lane {
    //! The fake write-op lane of the WP-5 S5 unit tests: it records every
    //! data-object trim op into [`super::test_ops`] and answers success. The
    //! op handle carries the action the `op_remove`/`op_truncate`/`op_zero`
    //! step selected; the `operate` step records it with the object name.
    use super::SparseFns;
    use super::test_ops;
    use std::ffi::{CStr, c_char, c_void};

    /// One recorded trim op handle: the action selected by the op step and
    /// the number of gather pieces appended by `op_write`.
    #[derive(Default)]
    struct TestTrimOp {
        action: &'static str,
        pieces: usize,
        /// Every op step in submission order.
        steps: Vec<&'static str>,
    }

    fn step(op: *mut c_void, name: &'static str) {
        unsafe { &mut *op.cast::<TestTrimOp>() }.steps.push(name);
    }

    unsafe extern "C" fn create() -> *mut c_void {
        Box::into_raw(Box::new(TestTrimOp::default())).cast()
    }
    unsafe extern "C" fn release(op: *mut c_void) {
        unsafe { drop(Box::from_raw(op.cast::<TestTrimOp>())) };
    }
    unsafe extern "C" fn remove(op: *mut c_void) {
        step(op, "remove");
        unsafe { &mut *op.cast::<TestTrimOp>() }.action = "remove";
    }
    unsafe extern "C" fn truncate(op: *mut c_void, _end: u64) {
        step(op, "truncate");
        unsafe { &mut *op.cast::<TestTrimOp>() }.action = "truncate";
    }
    unsafe extern "C" fn zero(op: *mut c_void, _offset: u64, _length: u64) {
        step(op, "zero");
        unsafe { &mut *op.cast::<TestTrimOp>() }.action = "zero";
    }
    unsafe extern "C" fn create_absent(op: *mut c_void, _exclusive: i32, _category: *const c_char) {
        step(op, "create");
    }
    unsafe extern "C" fn assert_exists(op: *mut c_void) {
        step(op, "assert_exists");
    }
    unsafe extern "C" fn writesame(
        op: *mut c_void,
        _pattern: *const c_char,
        _pattern_length: usize,
        _length: usize,
        _offset: u64,
    ) {
        step(op, "writesame");
        unsafe { &mut *op.cast::<TestTrimOp>() }.action = "writesame";
    }
    unsafe extern "C" fn cmpext(
        _op: *mut c_void,
        _input: *const c_char,
        _length: usize,
        _offset: u64,
        _result: *mut i32,
    ) {
    }
    unsafe extern "C" fn write(
        op: *mut c_void,
        _data: *const c_char,
        _length: usize,
        _offset: u64,
    ) {
        step(op, "write");
        let op = unsafe { &mut *op.cast::<TestTrimOp>() };
        op.action = "write";
        op.pieces += 1;
    }
    unsafe extern "C" fn exec(
        op: *mut c_void,
        _class: *const c_char,
        method: *const c_char,
        _payload: *const c_char,
        _length: usize,
        _result: *mut i32,
    ) {
        let copyup = unsafe { CStr::from_ptr(method) }.to_bytes() == b"copyup";
        step(op, if copyup { "copyup" } else { "exec" });
    }
    unsafe extern "C" fn assert_version(_op: *mut c_void, _version: u64) {}
    unsafe extern "C" fn snap_rollback(
        _op: *mut c_void,
        object: *const c_char,
        snapshot: u64,
    ) -> i32 {
        let object = unsafe { CStr::from_ptr(object) }.to_bytes().to_vec();
        test_ops::record_rollback(&object, snapshot);
        test_ops::take_rollback_failure().unwrap_or(0)
    }
    unsafe extern "C" fn read(
        _io: *mut c_void,
        _object: *const c_char,
        _buffer: *mut c_char,
        _length: usize,
        _offset: u64,
    ) -> i32 {
        0
    }
    unsafe extern "C" fn last_version(_io: *mut c_void) -> u64 {
        0
    }
    /// Submit one trim op: record the action with the object name and return
    /// the (possibly injected) `operate` result.
    unsafe extern "C" fn operate(
        op: *mut c_void,
        _io: *mut c_void,
        object: *const c_char,
        _time: *mut libc::time_t,
        _flags: i32,
    ) -> i32 {
        let object = unsafe { CStr::from_ptr(object) }.to_bytes().to_vec();
        let op = unsafe { &*op.cast::<TestTrimOp>() };
        test_ops::record_trim(&object, op.action, op.pieces);
        test_ops::record_data_op(&object, &op.steps)
    }

    /// The no-op destroy of the WP-5 S5 test lane: the ioctx is a null pointer
    /// owned by the test, not a provider allocation.
    pub unsafe extern "C" fn destroy(_io: *mut c_void) {}

    /// The fake `SparseFns` of the WP-5 S5 unit tests.
    pub fn sparse_fns() -> SparseFns {
        SparseFns {
            create,
            release,
            op_zero: zero,
            op_create: create_absent,
            op_assert_exists: assert_exists,
            op_remove: remove,
            op_truncate: truncate,
            op_writesame: writesame,
            op_cmpext: cmpext,
            op_write: write,
            op_exec: exec,
            operate,
            snap_rollback_object: snap_rollback,
            op_assert_version: assert_version,
            read,
            last_version,
        }
    }
}

/// A committed mutation's notify keeps its success: a timeout (diagnosed by
/// the raw notifier) or a missing header does not undo the commit.
fn committed_notify_status(status: i32) -> i32 {
    if [0, -libc::ENOENT, -libc::ETIMEDOUT].contains(&status) {
        0
    } else {
        status
    }
}
type WriteOpOperate =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_char, *mut libc::time_t, i32) -> i32;
type SnapRollbackObject = unsafe extern "C" fn(*mut c_void, *const c_char, u64) -> i32;
#[derive(Clone, Copy)]
struct HeaderRemoveProviderFns {
    create: CreateWriteOp,
    release: ReleaseWriteOp,
    exec: WriteOpExec,
    assert_version: WriteOpAssertVersion,
    remove: unsafe extern "C" fn(*mut c_void),
    operate: WriteOpOperate,
}

impl HeaderRemoveProviderFns {
    unsafe fn load(symbols: &Symbols) -> Result<Self, ContextError> {
        Ok(Self {
            create: unsafe { symbols.get(b"rados_create_write_op\0")? },
            release: unsafe { symbols.get(b"rados_release_write_op\0")? },
            exec: unsafe { symbols.get(b"rados_write_op_exec\0")? },
            assert_version: unsafe { symbols.get(b"rados_write_op_assert_version\0")? },
            remove: unsafe { symbols.get(b"rados_write_op_remove\0")? },
            operate: unsafe { symbols.get(b"rados_write_op_operate\0")? },
        })
    }
}

fn submit_versioned_header_remove(
    fns: HeaderRemoveProviderFns,
    io: *mut c_void,
    object: &CStr,
    version: u64,
) -> Result<bool, i32> {
    let op = unsafe { (fns.create)() };
    if op.is_null() {
        return Err(-libc::ENOMEM);
    }
    unsafe {
        (fns.assert_version)(op, version);
        (fns.remove)(op);
    }
    let status = unsafe { (fns.operate)(op, io, object.as_ptr(), ptr::null_mut(), 0) };
    unsafe { (fns.release)(op) };
    if status == -libc::ENOENT {
        Ok(false)
    } else if status != 0 {
        Err(status)
    } else {
        Ok(true)
    }
}

fn submit_asserted_header_remove(
    fns: HeaderRemoveProviderFns,
    io: *mut c_void,
    object: &CStr,
    assertion: &[u8],
) -> Result<bool, i32> {
    let op = unsafe { (fns.create)() };
    if op.is_null() {
        return Err(-libc::ENOMEM);
    }
    let mut assertion_status = 0;
    unsafe {
        (fns.exec)(
            op,
            c"lock".as_ptr(),
            c"assert_locked".as_ptr(),
            assertion.as_ptr().cast(),
            assertion.len(),
            &mut assertion_status,
        );
        (fns.remove)(op);
    }
    let status = unsafe { (fns.operate)(op, io, object.as_ptr(), ptr::null_mut(), 0) };
    unsafe { (fns.release)(op) };
    if status == -libc::ENOENT {
        if assertion_status != 0 {
            return Err(assertion_status);
        }
        return Ok(false);
    }
    if status != 0 {
        return Err(status);
    }
    if assertion_status != 0 {
        return Err(assertion_status);
    }
    Ok(true)
}

#[derive(Clone, Copy)]
struct SparseFns {
    create: CreateWriteOp,
    release: ReleaseWriteOp,
    op_zero: WriteOpZero,
    op_create: unsafe extern "C" fn(*mut c_void, i32, *const c_char),
    op_assert_exists: unsafe extern "C" fn(*mut c_void),
    op_remove: unsafe extern "C" fn(*mut c_void),
    op_truncate: unsafe extern "C" fn(*mut c_void, u64),
    op_writesame: unsafe extern "C" fn(*mut c_void, *const c_char, usize, usize, u64),
    op_cmpext: WriteOpCmpext,
    op_write: WriteOpWrite,
    op_exec: WriteOpExec,
    operate: WriteOpOperate,
    snap_rollback_object: SnapRollbackObject,
    op_assert_version: WriteOpAssertVersion,
    read: unsafe extern "C" fn(*mut c_void, *const c_char, *mut c_char, usize, u64) -> i32,
    last_version: unsafe extern "C" fn(*mut c_void) -> u64,
}

impl SparseFns {
    unsafe fn load(symbols: &Symbols) -> Result<Self, ContextError> {
        Ok(Self {
            create: unsafe { symbols.get(b"rados_create_write_op\0")? },
            release: unsafe { symbols.get(b"rados_release_write_op\0")? },
            op_zero: unsafe { symbols.get(b"rados_write_op_zero\0")? },
            op_create: unsafe { symbols.get(b"rados_write_op_create\0")? },
            op_assert_exists: unsafe { symbols.get(b"rados_write_op_assert_exists\0")? },
            op_remove: unsafe { symbols.get(b"rados_write_op_remove\0")? },
            op_truncate: unsafe { symbols.get(b"rados_write_op_truncate\0")? },
            op_writesame: unsafe { symbols.get(b"rados_write_op_writesame\0")? },
            op_cmpext: unsafe { symbols.get(b"rados_write_op_cmpext\0")? },
            op_write: unsafe { symbols.get(b"rados_write_op_write\0")? },
            op_exec: unsafe { symbols.get(b"rados_write_op_exec\0")? },
            operate: unsafe { symbols.get(b"rados_write_op_operate\0")? },
            snap_rollback_object: unsafe {
                symbols.get(b"rados_ioctx_selfmanaged_snap_rollback\0")?
            },
            op_assert_version: unsafe { symbols.get(b"rados_write_op_assert_version\0")? },
            read: unsafe { symbols.get(b"rados_read\0")? },
            last_version: unsafe { symbols.get(b"rados_get_last_version\0")? },
        })
    }
}

/// Classify a version/absence-guarded write. Only failures of the caller's
/// own guard are concurrent-mutation restarts: `-ERANGE`/`-EOVERFLOW` (the
/// asserted version moved) or `-ENOENT` (the object vanished) for a version
/// guard, `-EEXIST` for an exclusive create. A failed migration SnapContext
/// guard (also `-ERANGE`) stays an error.
fn unchanged_guard_outcome(
    status: i32,
    versioned: bool,
    migration_guard_failed: bool,
) -> Result<bool, i32> {
    if status == 0 {
        return Ok(true);
    }
    let concurrent = !migration_guard_failed
        && if versioned {
            matches!(-status, libc::ERANGE | libc::EOVERFLOW | libc::ENOENT)
        } else {
            status == -libc::EEXIST
        };
    if concurrent { Ok(false) } else { Err(status) }
}

/// The op step of one object-local sparse `action` over `range`, appended
/// after the caller's existence step. An empty range is `-EINVAL`.
fn sparse_step(
    action: SparseMutation,
    range: std::ops::Range<u64>,
) -> Result<impl FnOnce(&SparseFns, *mut c_void), i32> {
    let length = range
        .end
        .checked_sub(range.start)
        .filter(|length| *length != 0)
        .ok_or(-libc::EINVAL)?;
    let length_usize = usize::try_from(length).map_err(|_| -libc::EOVERFLOW)?;
    Ok(move |fns: &SparseFns, op: *mut c_void| unsafe {
        match action {
            SparseMutation::Remove => (fns.op_remove)(op),
            SparseMutation::Truncate => (fns.op_truncate)(op, range.start),
            SparseMutation::Zero => (fns.op_zero)(op, range.start, length),
            SparseMutation::ThickZero => {
                (fns.op_writesame)(op, c"".as_ptr(), 1, length_usize, range.start)
            }
        }
    })
}

/// Object-local sparse data action under the selected image SnapContext.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SparseMutation {
    /// Delete a whole data object.
    Remove,
    /// Zero an object-local byte range without materializing a large payload.
    Zero,
    /// Truncate a data object to an object-local size.
    Truncate,
    /// Persist a fully allocated zero-valued byte range.
    ThickZero,
}

/// Terminal result of one atomic object-local compare and mutation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompareWriteOutcome {
    /// Expected bytes matched and the mutation completed durably.
    Written,
    /// First differing byte within the data object.
    Mismatch(u64),
    /// Other negative errno from the provider or admission boundary.
    Failed(i32),
}

/// Atomic object-level fence for rebuilding independently mutable metadata.
#[derive(Clone, Copy, Debug)]
pub(crate) enum MetadataWriteCondition {
    Version(u64),
    Absent,
}

/// One private data ioctx. `&mut self` serializes its mutable RADOS write
/// context while separate lanes can submit concurrently without a lock.
pub struct WriteLane {
    io: *mut c_void,
    destroy: Destroy,
    sparse: SparseFns,
    set_write_context: SetWriteContext,
    watch_token: usize,
    selected: Option<ImageSnapContext>,
    migration_snapc_guard: Option<u64>,
    last_migration_guard_failed: bool,
}

impl std::fmt::Debug for WriteLane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriteLane").finish_non_exhaustive()
    }
}

impl Drop for WriteLane {
    fn drop(&mut self) {
        unsafe { (self.destroy)(self.io) };
    }
}

/// Total bytes of a non-empty gather list.
fn pieces_length(pieces: &[&[u8]]) -> Option<u64> {
    let mut length = 0u64;
    for piece in pieces {
        length = length.checked_add(piece.len() as u64)?;
    }
    (length != 0).then_some(length)
}

/// Append one object extent's gather list to a write op: one `op_write` step
/// per piece at consecutive offsets, so the provider sees one object write.
fn append_pieces(fns: &SparseFns, op: *mut c_void, pieces: &[&[u8]], offset: u64) {
    let mut at = offset;
    for piece in pieces {
        if piece.is_empty() {
            continue;
        }
        unsafe { (fns.op_write)(op, piece.as_ptr().cast(), piece.len(), at) };
        at += piece.len() as u64;
    }
}

impl WriteLane {
    /// The WP-5 S5 unit-test lane: a fixed `SparseFns` that records every trim
    /// op into [`super::test_ops`], a null ioctx and a no-op destroy. The
    /// `watch_token` must match the retained write permit.
    #[cfg(test)]
    pub fn for_test(set_write_context: SetWriteContext, watch_token: usize) -> Self {
        Self {
            io: ptr::null_mut(),
            destroy: test_lane::destroy,
            sparse: test_lane::sparse_fns(),
            set_write_context,
            watch_token,
            selected: None,
            migration_snapc_guard: None,
            last_migration_guard_failed: false,
        }
    }

    /// Select the migration LE guard for subsequent application mutations.
    /// History installation has its own GT guard and does not use this field.
    pub(crate) fn set_migration_snapc_guard(&mut self, sequence: Option<u64>) -> Result<(), i32> {
        if sequence.is_some_and(|sequence| sequence >= opwire::NOSNAP) {
            return Err(-libc::EINVAL);
        }
        self.migration_snapc_guard = sequence;
        self.last_migration_guard_failed = false;
        Ok(())
    }

    /// Whether application mutations carry a migration LE guard.
    #[cfg(feature = "experimental-aio")]
    pub(crate) fn migration_guarded(&self) -> bool {
        self.migration_snapc_guard.is_some()
    }

    /// Return whether the most recent DATA operation failed its migration
    /// assertion itself. This distinguishes a causal copy-up race from an
    /// unrelated provider `ERANGE`.
    pub(crate) fn take_migration_guard_failure(&mut self) -> bool {
        std::mem::take(&mut self.last_migration_guard_failed)
    }

    /// Append the pinned class sequence guard before a DATA mutation in the
    /// SAME transaction. State0 requires a strictly newer revision (copyup);
    /// state1 rejects only a sequence newer than the physical snapset. An
    /// absent snapset succeeds in either state and is not proof of imported
    /// history; callers must establish object history separately.
    fn append_snapc_guard(&self, op: *mut c_void, sequence: u64, state: u8, result: &mut i32) {
        let mut payload = sequence.to_le_bytes().to_vec();
        payload.push(state);
        unsafe {
            (self.sparse.op_exec)(
                op,
                c"rbd".as_ptr(),
                c"assert_snapc_seq".as_ptr(),
                payload.as_ptr().cast(),
                payload.len(),
                result,
            )
        };
    }

    /// The caller owns `result` until after synchronous operate and op release;
    /// providers publish the class result at completion, not when appending it.
    fn append_local_migration_guard(&self, op: *mut c_void, result: &mut i32) {
        if let Some(sequence) = self.migration_snapc_guard {
            self.append_snapc_guard(op, sequence, 1, result);
        }
    }

    fn guarded_status(&mut self, status: i32, guard_result: i32) -> i32 {
        self.last_migration_guard_failed = guard_result == -libc::ERANGE;
        if status == 0 && guard_result < 0 {
            guard_result
        } else {
            status
        }
    }

    /// Atomically install one migration revision only when its context is
    /// strictly newer than the physical snapset. A competing copier or local
    /// mutation at the same boundary yields ERANGE before changing any bytes.
    /// Some(empty) creates an empty whiteout; None removes an absent version.
    pub(crate) fn install_migration_revision(
        &mut self,
        permit: &WritePermit,
        object: &CStr,
        context: &ImageSnapContext,
        data: Option<&[u8]>,
    ) -> i32 {
        if permit.registration_token() != self.watch_token {
            return -libc::EINVAL;
        }
        self.migration_revision_with_context(object, context, data)
    }

    fn migration_revision_with_context(
        &mut self,
        object: &CStr,
        context: &ImageSnapContext,
        data: Option<&[u8]>,
    ) -> i32 {
        let selected = self.select_context(context);
        if selected != 0 {
            return selected;
        }
        let op = unsafe { (self.sparse.create)() };
        if op.is_null() {
            return -libc::ENOMEM;
        }
        let mut guarded = 0;
        self.append_snapc_guard(op, context.sequence, 0, &mut guarded);
        unsafe {
            if let Some(data) = data {
                (self.sparse.op_create)(op, 0, ptr::null());
                (self.sparse.op_truncate)(op, 0);
                if !data.is_empty() {
                    (self.sparse.op_write)(op, data.as_ptr().cast(), data.len(), 0);
                }
            } else {
                (self.sparse.op_remove)(op);
            }
        }
        let status =
            unsafe { (self.sparse.operate)(op, self.io, object.as_ptr(), ptr::null_mut(), 0) };
        unsafe { (self.sparse.release)(op) };
        if status == 0 && guarded < 0 {
            guarded
        } else if status == -libc::ENOENT && data.is_none() {
            0
        } else {
            status
        }
    }

    /// Truncate an existing tail object under the current image SnapContext.
    /// An absent object already exposes zeros on regrowth.
    pub fn truncate_object(
        &mut self,
        permit: &WritePermit,
        object: &CStr,
        context: &ImageSnapContext,
        size: u64,
    ) -> i32 {
        if permit.registration_token() != self.watch_token {
            return -libc::EINVAL;
        }
        let selected = self.select_context(context);
        if selected != 0 {
            return selected;
        }
        let op = unsafe { (self.sparse.create)() };
        if op.is_null() {
            return -libc::ENOMEM;
        }
        let mut guard = 0;
        self.append_local_migration_guard(op, &mut guard);
        unsafe { (self.sparse.op_truncate)(op, size) };
        let status =
            unsafe { (self.sparse.operate)(op, self.io, object.as_ptr(), ptr::null_mut(), 0) };
        unsafe { (self.sparse.release)(op) };
        let status = self.guarded_status(status, guard);
        if status == -libc::ENOENT { 0 } else { status }
    }

    /// Compare and replace one object-local range in a single RADOS write op.
    /// The provider copies both input ranges before synchronous submission.
    pub fn compare_and_write_object(
        &mut self,
        permit: &WritePermit,
        object: &CStr,
        context: &ImageSnapContext,
        expected: &[u8],
        replacement: &[&[u8]],
        offset: u64,
    ) -> CompareWriteOutcome {
        let mut replacement_length = 0usize;
        for fragment in replacement {
            replacement_length = match replacement_length.checked_add(fragment.len()) {
                Some(length) => length,
                None => return CompareWriteOutcome::Failed(-libc::EOVERFLOW),
            };
        }
        if permit.registration_token() != self.watch_token
            || expected.is_empty()
            || expected.len() > replacement_length
            || offset.checked_add(expected.len() as u64).is_none()
        {
            return CompareWriteOutcome::Failed(-libc::EINVAL);
        }
        let selected = self.select_context(context);
        if selected != 0 {
            return CompareWriteOutcome::Failed(selected);
        }
        let op = unsafe { (self.sparse.create)() };
        if op.is_null() {
            return CompareWriteOutcome::Failed(-libc::ENOMEM);
        }
        let mut guard = 0;
        self.append_local_migration_guard(op, &mut guard);
        let mut compare_result = 0i32;
        unsafe {
            (self.sparse.op_cmpext)(
                op,
                expected.as_ptr().cast(),
                expected.len(),
                offset,
                &mut compare_result,
            );
        }
        let mut written = 0usize;
        for fragment in replacement {
            if written == expected.len() {
                break;
            }
            let length = fragment.len().min(expected.len() - written);
            if length != 0 {
                unsafe {
                    (self.sparse.op_write)(
                        op,
                        fragment.as_ptr().cast(),
                        length,
                        offset + written as u64,
                    )
                };
                written += length;
            }
        }
        let status =
            unsafe { (self.sparse.operate)(op, self.io, object.as_ptr(), ptr::null_mut(), 0) };
        unsafe { (self.sparse.release)(op) };
        let status = self.guarded_status(status, guard);
        if status == 0 {
            CompareWriteOutcome::Written
        } else if let Some(index) = opwire::errno::cmpext_index(status)
            .or_else(|| opwire::errno::cmpext_index(compare_result))
        {
            CompareWriteOutcome::Mismatch(index)
        } else {
            CompareWriteOutcome::Failed(status)
        }
    }
    /// Read one object-local HEAD range and the object's user version from
    /// the same synchronous read. The lane ioctx is private to its serial
    /// writer (`&mut self`), so the captured version belongs to this read.
    /// `Ok(None)` means the object is absent; `Ok(Some((bytes, version)))`
    /// may be short at the object end.
    pub fn read_object_versioned(
        &mut self,
        object: &CStr,
        buffer: &mut [u8],
        offset: u64,
    ) -> Result<Option<(usize, u64)>, i32> {
        let read = unsafe {
            (self.sparse.read)(
                self.io,
                object.as_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                offset,
            )
        };
        if read == -libc::ENOENT {
            return Ok(None);
        }
        if read < 0 {
            return Err(read);
        }
        let read = read as usize;
        if read > buffer.len() {
            return Err(-libc::EIO);
        }
        Ok(Some((read, unsafe { (self.sparse.last_version)(self.io) })))
    }

    /// Sparse reply and version from one read on this lane's private ioctx.
    #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
    pub(crate) fn read_sparse_object_versioned(
        &mut self,
        contexts: &RadosContextPair,
        object: &CStr,
        length: usize,
        offset: u64,
    ) -> Result<Option<(super::sparse_read::SparseReply, u64)>, i32> {
        match contexts.read_sparse_object_on(self.io, object, length, offset) {
            Err(status) if status == -libc::ENOENT => Ok(None),
            Err(status) => Err(status),
            Ok(reply) => {
                let version = unsafe { (self.sparse.last_version)(self.io) };
                if version == u64::MAX {
                    return Err(-libc::EIO);
                }
                Ok(Some((reply, version)))
            }
        }
    }

    /// Write `data` only if the object is unchanged since a versioned read:
    /// `Some(version)` asserts that user version, `None` requires the object
    /// to still be absent (exclusive create). `Ok(false)` reports a guard
    /// failure caused by a concurrent mutation (version moved, object
    /// created or removed); the caller restarts its read-modify-write.
    pub fn write_object_if_unchanged(
        &mut self,
        permit: &WritePermit,
        object: &CStr,
        context: &ImageSnapContext,
        data: &[u8],
        offset: u64,
        version: Option<u64>,
    ) -> Result<bool, i32> {
        if permit.registration_token() != self.watch_token
            || data.is_empty()
            || offset.checked_add(data.len() as u64).is_none()
        {
            return Err(-libc::EINVAL);
        }
        let selected = self.select_context(context);
        if selected != 0 {
            return Err(selected);
        }
        let op = unsafe { (self.sparse.create)() };
        if op.is_null() {
            return Err(-libc::ENOMEM);
        }
        let mut guard = 0;
        self.append_local_migration_guard(op, &mut guard);
        match version {
            Some(version) => unsafe { (self.sparse.op_assert_version)(op, version) },
            None => unsafe { (self.sparse.op_create)(op, 1, ptr::null()) },
        }
        unsafe { (self.sparse.op_write)(op, data.as_ptr().cast(), data.len(), offset) };
        let status =
            unsafe { (self.sparse.operate)(op, self.io, object.as_ptr(), ptr::null_mut(), 0) };
        unsafe { (self.sparse.release)(op) };
        let migration_guard_failed = guard < 0;
        let status = self.guarded_status(status, guard);
        unchanged_guard_outcome(status, version.is_some(), migration_guard_failed)
    }

    /// Submit one object-local write with a complete, already observed
    /// self-managed SnapContext. A zero result is the provider's synchronous
    /// durable result; image-level admission and copy-up are separate.
    /// `data` is the gather list of one object extent (an application iovec
    /// cut at the object boundary): ONE RADOS op either way.
    ///
    /// The caller retains `data` until this call returns. The image owner
    /// must validate its watch, lock, layout and copy-up policy first.
    pub fn write_object(
        &mut self,
        permit: &WritePermit,
        object: &CStr,
        context: &ImageSnapContext,
        data: &[&[u8]],
        offset: u64,
    ) -> i32 {
        if permit.registration_token() != self.watch_token {
            return -libc::EINVAL;
        }
        self.write_object_with_context(object, context, data, offset)
    }

    /// Submit one object-local write without waiting for it: the pipelined
    /// DATA path (adr 0532). The complete SnapContext is selected on this
    /// lane's ioctx first; the provider captures it at submission, so later
    /// selections do not affect an in-flight write. Lanes with a migration
    /// guard refuse: their guard result needs synchronous ownership. `data`
    /// is the payload as a gather list (an application iovec cut at the
    /// object extent): ONE RADOS write either way.
    ///
    /// # Safety
    /// `data` stays valid and unchanged until `callback` runs; `arg` is the
    /// callback state consumed exactly once on a successful submission.
    #[cfg(feature = "experimental-aio")]
    pub(crate) unsafe fn submit_object_write(
        &mut self,
        permit: &WritePermit,
        object: &CStr,
        context: &ImageSnapContext,
        data: &[&[u8]],
        offset: u64,
        submit: super::PipelinedSubmit,
    ) -> i32 {
        if permit.registration_token() != self.watch_token || self.migration_snapc_guard.is_some() {
            return -libc::EINVAL;
        }
        let length = data.iter().map(|piece| piece.len() as u64).sum::<u64>();
        if length == 0 || offset.checked_add(length).is_none() {
            return -libc::EINVAL;
        }
        let selected = self.select_context(context);
        if selected != 0 {
            return selected;
        }
        unsafe {
            submit
                .aio
                .submit_write(self.io, object, data, offset, submit.arg, submit.callback)
        }
    }

    /// Existing clone-object fast path: assertion and data write are atomic.
    /// `data` is the extent's gather list; every piece is one step of the
    /// same op.
    pub fn write_existing_object(
        &mut self,
        permit: &WritePermit,
        object: &CStr,
        context: &ImageSnapContext,
        data: &[&[u8]],
        offset: u64,
    ) -> i32 {
        let Some(length) = pieces_length(data) else {
            return -libc::EINVAL;
        };
        if offset.checked_add(length).is_none() {
            return -libc::EINVAL;
        }
        self.existing_op(permit, object, context, |fns, op| {
            append_pieces(fns, op, data, offset)
        })
    }

    /// An asserted sparse mutation never creates a missing child before copyup.
    pub fn mutate_existing_object(
        &mut self,
        permit: &WritePermit,
        object: &CStr,
        context: &ImageSnapContext,
        action: SparseMutation,
        range: std::ops::Range<u64>,
    ) -> i32 {
        match sparse_step(action, range) {
            Ok(step) => self.existing_op(permit, object, context, step),
            Err(status) => status,
        }
    }

    /// A whole-object sparse mutation of a clone object that needs none of
    /// its inherited bytes (no child snapshot to preserve them): a
    /// non-exclusive create plus the mutation, so the result is an existing
    /// object that masks the parent whether or not the child existed, without
    /// reading the parent (clone-write-copyup.md "create+truncate0").
    pub(crate) fn mutate_created_object(
        &mut self,
        permit: &WritePermit,
        object: &CStr,
        context: &ImageSnapContext,
        action: SparseMutation,
        range: std::ops::Range<u64>,
    ) -> i32 {
        match sparse_step(action, range) {
            Ok(step) => self.prefixed_op(
                permit,
                object,
                context,
                |fns, op| unsafe { (fns.op_create)(op, 0, ptr::null()) },
                step,
            ),
            Err(status) => status,
        }
    }

    /// Repeat a pattern only if the child object already exists.
    pub fn writesame_existing_object(
        &mut self,
        permit: &WritePermit,
        object: &CStr,
        context: &ImageSnapContext,
        pattern: &[u8],
        range: std::ops::Range<u64>,
    ) -> i32 {
        let Some(length) = range
            .end
            .checked_sub(range.start)
            .and_then(|length| usize::try_from(length).ok())
        else {
            return -libc::EINVAL;
        };
        if pattern.is_empty() || length == 0 || !length.is_multiple_of(pattern.len()) {
            return -libc::EINVAL;
        }
        self.existing_op(permit, object, context, |fns, op| unsafe {
            (fns.op_writesame)(
                op,
                pattern.as_ptr().cast(),
                pattern.len(),
                length,
                range.start,
            )
        })
    }

    fn existing_op(
        &mut self,
        permit: &WritePermit,
        object: &CStr,
        context: &ImageSnapContext,
        build: impl FnOnce(&SparseFns, *mut c_void),
    ) -> i32 {
        self.prefixed_op(
            permit,
            object,
            context,
            |fns, op| unsafe { (fns.op_assert_exists)(op) },
            build,
        )
    }

    /// One object write op: the migration guard, `prefix` (the existence
    /// step), then `build`, under the current child SnapContext.
    fn prefixed_op(
        &mut self,
        permit: &WritePermit,
        object: &CStr,
        context: &ImageSnapContext,
        prefix: impl FnOnce(&SparseFns, *mut c_void),
        build: impl FnOnce(&SparseFns, *mut c_void),
    ) -> i32 {
        if permit.registration_token() != self.watch_token {
            return -libc::EINVAL;
        }
        let selected = self.select_context(context);
        if selected != 0 {
            return selected;
        }
        let op = unsafe { (self.sparse.create)() };
        if op.is_null() {
            return -libc::ENOMEM;
        }
        let mut guard = 0;
        self.append_local_migration_guard(op, &mut guard);
        prefix(&self.sparse, op);
        build(&self.sparse, op);
        let status =
            unsafe { (self.sparse.operate)(op, self.io, object.as_ptr(), ptr::null_mut(), 0) };
        unsafe { (self.sparse.release)(op) };
        self.guarded_status(status, guard)
    }

    // The empty inherited baseline and the mutation belong to one object
    // transaction under the child's current snapshot context. The class call
    // is idempotent if another client materialized the object first.
    fn empty_copyup_op(
        &mut self,
        permit: &WritePermit,
        object: &CStr,
        context: &ImageSnapContext,
        build: impl FnOnce(&SparseFns, *mut c_void),
    ) -> i32 {
        if permit.registration_token() != self.watch_token {
            return -libc::EINVAL;
        }
        self.empty_copyup_op_admitted(object, context, build)
    }

    fn empty_copyup_op_admitted(
        &mut self,
        object: &CStr,
        context: &ImageSnapContext,
        build: impl FnOnce(&SparseFns, *mut c_void),
    ) -> i32 {
        let selected = self.select_context(context);
        if selected != 0 {
            return selected;
        }
        let op = unsafe { (self.sparse.create)() };
        if op.is_null() {
            return -libc::ENOMEM;
        }
        let mut guard = 0;
        let mut class_status = 0;
        self.append_local_migration_guard(op, &mut guard);
        unsafe {
            (self.sparse.op_exec)(
                op,
                c"rbd".as_ptr(),
                c"copyup".as_ptr(),
                c"".as_ptr(),
                0,
                &mut class_status,
            );
        }
        build(&self.sparse, op);
        let status =
            unsafe { (self.sparse.operate)(op, self.io, object.as_ptr(), ptr::null_mut(), 0) };
        unsafe { (self.sparse.release)(op) };
        let status = self.guarded_status(status, guard);
        if status != 0 { status } else { class_status }
    }

    pub(crate) fn write_after_empty_copyup(
        &mut self,
        permit: &WritePermit,
        object: &CStr,
        context: &ImageSnapContext,
        data: &[&[u8]],
        offset: u64,
    ) -> i32 {
        let Some(length) = pieces_length(data) else {
            return -libc::EINVAL;
        };
        if offset.checked_add(length).is_none() {
            return -libc::EINVAL;
        }
        self.empty_copyup_op(permit, object, context, |fns, op| {
            append_pieces(fns, op, data, offset)
        })
    }

    pub(crate) fn writesame_after_empty_copyup(
        &mut self,
        permit: &WritePermit,
        object: &CStr,
        context: &ImageSnapContext,
        pattern: &[u8],
        range: std::ops::Range<u64>,
    ) -> i32 {
        let Some(length) = range
            .end
            .checked_sub(range.start)
            .and_then(|length| usize::try_from(length).ok())
        else {
            return -libc::EINVAL;
        };
        if pattern.is_empty() || length == 0 || !length.is_multiple_of(pattern.len()) {
            return -libc::EINVAL;
        }
        self.empty_copyup_op(permit, object, context, |fns, op| unsafe {
            (fns.op_writesame)(
                op,
                pattern.as_ptr().cast(),
                pattern.len(),
                length,
                range.start,
            )
        })
    }

    pub(crate) fn sparse_after_empty_copyup(
        &mut self,
        permit: &WritePermit,
        object: &CStr,
        context: &ImageSnapContext,
        action: SparseMutation,
        range: std::ops::Range<u64>,
    ) -> i32 {
        match sparse_step(action, range) {
            Ok(step) => self.empty_copyup_op(permit, object, context, step),
            Err(status) => status,
        }
    }

    /// Perform a sparse action with the same watched admission and snapshot
    /// context as an ordinary data write. An absent removed object is already
    /// in the requested state.
    pub fn mutate_object(
        &mut self,
        permit: &WritePermit,
        object: &CStr,
        context: &ImageSnapContext,
        action: SparseMutation,
        offset: u64,
        length: u64,
    ) -> i32 {
        if permit.registration_token() != self.watch_token
            || length == 0
            || offset.checked_add(length).is_none()
        {
            return -libc::EINVAL;
        }
        let selected = self.select_context(context);
        if selected != 0 {
            return selected;
        }
        match action {
            SparseMutation::Remove => {
                let op = unsafe { (self.sparse.create)() };
                if op.is_null() {
                    return -libc::ENOMEM;
                }
                let mut guard = 0;
                self.append_local_migration_guard(op, &mut guard);
                unsafe { (self.sparse.op_remove)(op) };
                let status = unsafe {
                    (self.sparse.operate)(op, self.io, object.as_ptr(), ptr::null_mut(), 0)
                };
                unsafe { (self.sparse.release)(op) };
                let status = self.guarded_status(status, guard);
                if status == -libc::ENOENT { 0 } else { status }
            }
            SparseMutation::Zero => {
                let op = unsafe { (self.sparse.create)() };
                if op.is_null() {
                    return -libc::ENOMEM;
                }
                let mut guard = 0;
                self.append_local_migration_guard(op, &mut guard);
                unsafe { (self.sparse.op_zero)(op, offset, length) };
                let status = unsafe {
                    (self.sparse.operate)(op, self.io, object.as_ptr(), ptr::null_mut(), 0)
                };
                unsafe { (self.sparse.release)(op) };
                let status = self.guarded_status(status, guard);
                if status == -libc::ENOENT { 0 } else { status }
            }
            SparseMutation::Truncate => self.truncate_object(permit, object, context, offset),
            SparseMutation::ThickZero => {
                self.writesame_object(permit, object, context, &[0], length, offset)
            }
        }
    }

    /// Restore one data object from a self-managed pool snapshot.
    ///
    /// The surrounding image operation must retain a watched write permit
    /// and any enabled header/object-map authority for the entire sequence.
    /// Plain images do not require those optional class locks.
    pub fn rollback_object(
        &mut self,
        permit: &WritePermit,
        object: &CStr,
        context: &ImageSnapContext,
        snapshot_id: u64,
    ) -> i32 {
        if permit.registration_token() != self.watch_token {
            return -libc::EINVAL;
        }
        let selected = self.select_context(context);
        if selected != 0 {
            return selected;
        }
        unsafe { (self.sparse.snap_rollback_object)(self.io, object.as_ptr(), snapshot_id) }
    }

    /// Run the pinned `rbd` `sparsify` class method on one data object,
    /// dropping its fully-zero `sparse_size` regions. When `remove_empty` is
    /// set, an object left with no allocated data is removed. The surrounding
    /// image operation must hold a watched write permit.
    pub fn sparsify_object(
        &mut self,
        permit: &WritePermit,
        object: &CStr,
        context: &ImageSnapContext,
        sparse_size: u64,
        remove_empty: bool,
    ) -> i32 {
        if permit.registration_token() != self.watch_token {
            return -libc::EINVAL;
        }
        let selected = self.select_context(context);
        if selected != 0 {
            return selected;
        }
        let mut payload = Vec::with_capacity(9);
        payload.extend_from_slice(&sparse_size.to_le_bytes());
        payload.push(remove_empty as u8);
        let op = unsafe { (self.sparse.create)() };
        if op.is_null() {
            return -libc::ENOMEM;
        }
        let mut class_status = 0;
        unsafe {
            (self.sparse.op_exec)(
                op,
                c"rbd".as_ptr(),
                c"sparsify".as_ptr(),
                payload.as_ptr().cast(),
                payload.len(),
                &mut class_status,
            );
        }
        let status =
            unsafe { (self.sparse.operate)(op, self.io, object.as_ptr(), ptr::null_mut(), 0) };
        unsafe { (self.sparse.release)(op) };
        if status != 0 {
            return status;
        }
        class_status
    }

    /// Compare the full candidate tail and trim it in one server transaction.
    /// A mismatch leaves the object unchanged so the caller can reread it.
    pub fn compare_and_trim_object(
        &mut self,
        permit: &WritePermit,
        object: &CStr,
        context: &ImageSnapContext,
        expected_tail: &[u8],
        new_size: u64,
        remove_empty: bool,
    ) -> CompareWriteOutcome {
        if permit.registration_token() != self.watch_token {
            return CompareWriteOutcome::Failed(-libc::EINVAL);
        }
        self.compare_trim_with_context(object, context, expected_tail, new_size, remove_empty)
    }

    fn compare_trim_with_context(
        &mut self,
        object: &CStr,
        context: &ImageSnapContext,
        expected_tail: &[u8],
        new_size: u64,
        remove_empty: bool,
    ) -> CompareWriteOutcome {
        if expected_tail.is_empty() || new_size.checked_add(expected_tail.len() as u64).is_none() {
            return CompareWriteOutcome::Failed(-libc::EINVAL);
        }
        let selected = self.select_context(context);
        if selected != 0 {
            return CompareWriteOutcome::Failed(selected);
        }
        let op = unsafe { (self.sparse.create)() };
        if op.is_null() {
            return CompareWriteOutcome::Failed(-libc::ENOMEM);
        }
        let mut compared = 0;
        unsafe {
            (self.sparse.op_cmpext)(
                op,
                expected_tail.as_ptr().cast(),
                expected_tail.len(),
                new_size,
                &mut compared,
            );
            if new_size == 0 && remove_empty {
                (self.sparse.op_remove)(op);
            } else {
                (self.sparse.op_truncate)(op, new_size);
            }
        }
        let status =
            unsafe { (self.sparse.operate)(op, self.io, object.as_ptr(), ptr::null_mut(), 0) };
        unsafe { (self.sparse.release)(op) };
        if status == 0 {
            CompareWriteOutcome::Written
        } else if let Some(index) =
            opwire::errno::cmpext_index(status).or_else(|| opwire::errno::cmpext_index(compared))
        {
            CompareWriteOutcome::Mismatch(index)
        } else {
            CompareWriteOutcome::Failed(status)
        }
    }

    /// Run the pinned `rbd` `copyup` class method on one data object with a
    /// blank snapshot context: the method writes the parent bytes into the
    /// object when absent and succeeds without writing when it exists. The
    /// surrounding image operation must hold a watched write permit.
    pub fn copyup_object(&mut self, permit: &WritePermit, object: &CStr, data: &[u8]) -> i32 {
        if permit.registration_token() != self.watch_token {
            return -libc::EINVAL;
        }
        self.copyup_object_admitted(object, data)
    }

    fn copyup_object_admitted(&mut self, object: &CStr, data: &[u8]) -> i32 {
        let blank = ImageSnapContext {
            sequence: 0,
            ids: Vec::new(),
        };
        if self.select_context(&blank) != 0 {
            return -libc::EINVAL;
        }
        let op = unsafe { (self.sparse.create)() };
        if op.is_null() {
            return -libc::ENOMEM;
        }
        let mut class_status = 0;
        unsafe {
            (self.sparse.op_exec)(
                op,
                c"rbd".as_ptr(),
                c"copyup".as_ptr(),
                data.as_ptr().cast(),
                data.len(),
                &mut class_status,
            );
        }
        let status =
            unsafe { (self.sparse.operate)(op, self.io, object.as_ptr(), ptr::null_mut(), 0) };
        unsafe { (self.sparse.release)(op) };
        if status != 0 {
            diag!(
                "WARNING RBD COPYUP failed (bytes={} operate_status={} class_status={class_status})",
                data.len(),
                status
            );
            return status;
        }
        if class_status != 0 {
            diag!(
                "WARNING RBD COPYUP failed (bytes={} operate_status=0 class_status={class_status})",
                data.len()
            );
        }
        class_status
    }

    /// Repeat one compact pattern within a data object. Long ranges split at
    /// the RADOS scalar boundary while keeping the pattern phase intact.
    pub fn writesame_object(
        &mut self,
        permit: &WritePermit,
        object: &CStr,
        context: &ImageSnapContext,
        pattern: &[u8],
        length: u64,
        offset: u64,
    ) -> i32 {
        if permit.registration_token() != self.watch_token
            || pattern.is_empty()
            || length == 0
            || !length.is_multiple_of(pattern.len() as u64)
            || offset.checked_add(length).is_none()
        {
            return -libc::EINVAL;
        }
        let maximum = u64::from(u32::MAX / 2);
        let step_limit = maximum - maximum % pattern.len() as u64;
        if step_limit == 0 {
            return -libc::E2BIG;
        }
        let selected = self.select_context(context);
        if selected != 0 {
            return selected;
        }
        let mut remaining = length;
        let mut at = offset;
        while remaining != 0 {
            let step = remaining.min(step_limit) as usize;
            let op = unsafe { (self.sparse.create)() };
            if op.is_null() {
                return -libc::ENOMEM;
            }
            let mut guard = 0;
            self.append_local_migration_guard(op, &mut guard);
            unsafe {
                (self.sparse.op_writesame)(op, pattern.as_ptr().cast(), pattern.len(), step, at)
            };
            let status =
                unsafe { (self.sparse.operate)(op, self.io, object.as_ptr(), ptr::null_mut(), 0) };
            unsafe { (self.sparse.release)(op) };
            let status = self.guarded_status(status, guard);
            if status != 0 {
                return status;
            }
            at += step as u64;
            remaining -= step as u64;
        }
        0
    }

    fn write_object_with_context(
        &mut self,
        object: &CStr,
        context: &ImageSnapContext,
        data: &[&[u8]],
        offset: u64,
    ) -> i32 {
        let Some(length) = pieces_length(data) else {
            return -libc::EINVAL;
        };
        if offset.checked_add(length).is_none() {
            return -libc::EINVAL;
        }
        let selected = self.select_context(context);
        if selected != 0 {
            return selected;
        }
        let op = unsafe { (self.sparse.create)() };
        if op.is_null() {
            return -libc::ENOMEM;
        }
        let mut guard = 0;
        self.append_local_migration_guard(op, &mut guard);
        append_pieces(&self.sparse, op, data, offset);
        let status =
            unsafe { (self.sparse.operate)(op, self.io, object.as_ptr(), ptr::null_mut(), 0) };
        unsafe { (self.sparse.release)(op) };
        self.guarded_status(status, guard)
    }

    fn select_context(&mut self, context: &ImageSnapContext) -> i32 {
        if context.ids.len() > i32::MAX as usize
            || context.sequence > u64::MAX - 2
            || context.ids.first().is_some_and(|id| *id > context.sequence)
            || context.ids.windows(2).any(|ids| ids[0] <= ids[1])
        {
            return -libc::EINVAL;
        }
        if self.selected.as_ref() != Some(context) {
            let mut ids = context.ids.clone();
            let status = unsafe {
                (self.set_write_context)(
                    self.io,
                    context.sequence,
                    if ids.is_empty() {
                        ptr::null_mut()
                    } else {
                        ids.as_mut_ptr()
                    },
                    ids.len() as i32,
                )
            };
            if status != 0 {
                return status;
            }
            self.selected = Some(context.clone());
        }
        0
    }
}

impl RadosContextPair {
    /// Execute one metadata mutation on an existing image header. The caller
    /// owns the required watch admission, notification and refresh ordering.
    pub fn write_header_class(&mut self, image_id: &[u8], method: &CStr, payload: &[u8]) -> i32 {
        self.write_header_class_in(image_id, c"rbd", method, payload)
    }

    /// Execute one named class mutation on an existing image header.
    pub fn write_header_class_in(
        &mut self,
        image_id: &[u8],
        class: &CStr,
        method: &CStr,
        payload: &[u8],
    ) -> i32 {
        let mut name = b"rbd_header.".to_vec();
        name.extend_from_slice(image_id);
        let Ok(name) = CString::new(name) else {
            return -libc::EINVAL;
        };
        self.write_class_on_metadata_object(&name, class, method, payload)
    }

    /// The format-1 resize header commit (spec "Resize"): a plain WRITE of the
    /// little-endian image-size field at offset 80 of `<name>.rbd`, no class
    /// call and no version assert. The header-object op carries an empty
    /// SnapContext, which the metadata ioctx holds by default.
    #[cfg(feature = "experimental-write")]
    pub fn write_legacy_resize_header(&self, object: &CStr, size: u64) -> i32 {
        let data = size.to_le_bytes();
        unsafe {
            (self.owner.fns.write)(
                self.owner.metadata,
                object.as_ptr(),
                data.as_ptr().cast::<c_char>(),
                data.len(),
                80,
            )
        }
    }

    /// Execute one named class mutation on an arbitrary metadata object of
    /// this context, such as the pool's `rbd_children` object.
    pub fn write_metadata_class_object(
        &mut self,
        object: &CStr,
        class: &CStr,
        method: &CStr,
        payload: &[u8],
    ) -> i32 {
        // The unit-test fake sits at this boundary: the in-process provider has
        // no class write symbols, so a fake endpoint records the submitted
        // call and answers the OSD reply the test injects.
        #[cfg(test)]
        if let Some(status) =
            test_ops::intercept_class_call(object.to_bytes(), method.to_bytes(), payload)
        {
            return status;
        }
        self.write_class_on_metadata_object(object, class, method, payload)
    }

    pub(crate) fn write_metadata_class_conditioned(
        &mut self,
        object: &CStr,
        class: &CStr,
        method: &CStr,
        payload: &[u8],
        condition: MetadataWriteCondition,
    ) -> i32 {
        self.write_class_ops_on_metadata_object_conditioned(
            object,
            &[(class, method, payload)],
            Some(condition),
            false,
        )
    }

    /// Execute one named class mutation on the image's head object map.
    pub fn write_object_map_class_in(
        &mut self,
        image_id: &[u8],
        class: &CStr,
        method: &CStr,
        payload: &[u8],
    ) -> i32 {
        let mut name = b"rbd_object_map.".to_vec();
        name.extend_from_slice(image_id);
        let Ok(name) = CString::new(name) else {
            return -libc::EINVAL;
        };
        self.write_class_on_metadata_object(&name, class, method, payload)
    }

    /// Submit a map mutation with its ownership assertion in one RADOS
    /// write operation. The class transaction aborts the mutation if the
    /// assertion fails.
    pub fn write_object_map_asserted(
        &mut self,
        image_id: &[u8],
        assertion: &[u8],
        method: &CStr,
        payload: &[u8],
    ) -> i32 {
        let mut name = b"rbd_object_map.".to_vec();
        name.extend_from_slice(image_id);
        let Ok(name) = CString::new(name) else {
            return -libc::EINVAL;
        };
        self.write_class_ops_on_metadata_object(
            &name,
            &[
                (c"lock", c"assert_locked", assertion),
                (c"rbd", method, payload),
            ],
        )
    }

    /// Repair corrupt/short map data in the same transaction as the actual
    /// map assertion. Failed assertions cannot truncate the stored map.
    pub(crate) fn repair_object_map_asserted(
        &mut self,
        image_id: &[u8],
        assertion: &[u8],
        objects: u64,
        truncate: bool,
    ) -> i32 {
        let name = match CString::new([b"rbd_object_map.".as_slice(), image_id].concat()) {
            Ok(name) => name,
            Err(_) => return -libc::EINVAL,
        };
        let mut payload = objects.to_le_bytes().to_vec();
        payload.push(rustyrbd::ObjectState::Nonexistent as u8);
        self.write_class_ops_on_metadata_object_conditioned(
            &name,
            &[
                (c"lock", c"assert_locked", assertion),
                (c"rbd", c"object_map_resize", &payload),
            ],
            None,
            truncate,
        )
    }

    /// Submit a header mutation with the matching managed-lock assertion in
    /// the same RADOS write operation.
    pub fn write_header_asserted(
        &mut self,
        image_id: &[u8],
        assertion: &[u8],
        method: &CStr,
        payload: &[u8],
    ) -> i32 {
        let mut name = b"rbd_header.".to_vec();
        name.extend_from_slice(image_id);
        let Ok(name) = CString::new(name) else {
            return -libc::EINVAL;
        };
        self.write_class_ops_on_metadata_object(
            &name,
            &[
                (c"lock", c"assert_locked", assertion),
                (c"rbd", method, payload),
            ],
        )
    }

    fn write_class_on_metadata_object(
        &mut self,
        name: &CStr,
        class: &CStr,
        method: &CStr,
        payload: &[u8],
    ) -> i32 {
        self.write_class_ops_on_metadata_object(name, &[(class, method, payload)])
    }

    fn write_class_ops_on_metadata_object(
        &mut self,
        name: &CStr,
        operations: &[(&CStr, &CStr, &[u8])],
    ) -> i32 {
        self.write_class_ops_on_metadata_object_conditioned(name, operations, None, false)
    }

    fn write_class_ops_on_metadata_object_conditioned(
        &mut self,
        name: &CStr,
        operations: &[(&CStr, &CStr, &[u8])],
        condition: Option<MetadataWriteCondition>,
        truncate_before_second: bool,
    ) -> i32 {
        if operations.is_empty() || operations.len() > 2 {
            return -libc::EINVAL;
        }
        let Ok(create) = (unsafe {
            self.symbols
                .get::<CreateWriteOp>(b"rados_create_write_op\0")
        }) else {
            return -libc::ENOSYS;
        };
        let Ok(release) = (unsafe {
            self.symbols
                .get::<ReleaseWriteOp>(b"rados_release_write_op\0")
        }) else {
            return -libc::ENOSYS;
        };
        let Ok(exec) = (unsafe { self.symbols.get::<WriteOpExec>(b"rados_write_op_exec\0") })
        else {
            return -libc::ENOSYS;
        };
        let Ok(operate) = (unsafe {
            self.symbols
                .get::<WriteOpOperate>(b"rados_write_op_operate\0")
        }) else {
            return -libc::ENOSYS;
        };
        type AssertVersion = unsafe extern "C" fn(*mut c_void, u64);
        type CreateExclusive = unsafe extern "C" fn(*mut c_void, i32, *const c_char);
        let assert_version = if matches!(condition, Some(MetadataWriteCondition::Version(_))) {
            match unsafe {
                self.symbols
                    .get::<AssertVersion>(b"rados_write_op_assert_version\0")
            } {
                Ok(call) => Some(call),
                Err(_) => return -libc::ENOSYS,
            }
        } else {
            None
        };
        let create_exclusive = if matches!(condition, Some(MetadataWriteCondition::Absent)) {
            match unsafe {
                self.symbols
                    .get::<CreateExclusive>(b"rados_write_op_create\0")
            } {
                Ok(call) => Some(call),
                Err(_) => return -libc::ENOSYS,
            }
        } else {
            None
        };
        let truncate = if truncate_before_second {
            if operations.len() != 2 {
                return -libc::EINVAL;
            }
            match unsafe {
                self.symbols.get::<unsafe extern "C" fn(*mut c_void, u64)>(
                    c"rados_write_op_truncate".to_bytes_with_nul(),
                )
            } {
                Ok(call) => Some(call),
                Err(_) => return -libc::ENOSYS,
            }
        } else {
            None
        };
        let op = unsafe { create() };
        if op.is_null() {
            return -libc::ENOMEM;
        }
        match condition {
            Some(MetadataWriteCondition::Version(version)) => unsafe {
                assert_version.unwrap()(op, version)
            },
            Some(MetadataWriteCondition::Absent) => unsafe {
                create_exclusive.unwrap()(op, 1, ptr::null())
            },
            None => {}
        }
        let mut class_statuses = [0; 2];
        for (index, (class, method, payload)) in operations.iter().enumerate() {
            if index == 1
                && let Some(truncate) = truncate
            {
                unsafe { truncate(op, 0) };
            }
            unsafe {
                exec(
                    op,
                    class.as_ptr(),
                    method.as_ptr(),
                    payload.as_ptr().cast(),
                    payload.len(),
                    &mut class_statuses[index],
                )
            };
        }
        let status = unsafe { operate(op, self.owner.metadata, name.as_ptr(), ptr::null_mut(), 0) };
        unsafe { release(op) };
        if status != 0 {
            return status;
        }
        class_statuses
            .into_iter()
            .find(|status| *status != 0)
            .unwrap_or(0)
    }

    /// Notify header watchers after a committed metadata update. The reply
    /// buffer is owned by librados and released through its matching symbol.
    pub fn notify_image_update(&self, image_id: &[u8]) -> i32 {
        let mut name = b"rbd_header.".to_vec();
        name.extend_from_slice(image_id);
        let Ok(name) = CString::new(name) else {
            return -libc::EINVAL;
        };
        self.notify_image_object(&name)
    }

    /// Notify the watchers of one metadata object. Pinned HeaderUpdate uses an
    /// explicit five-second notify deadline.
    pub(crate) fn notify_image_object(&self, name: &CStr) -> i32 {
        self.notify_metadata_object(name, &rustyrbd::HEADER_UPDATE_NOTIFY, 5_000)
    }

    /// Finish a successful image mutation's notification wrapper. Timeout is
    /// diagnosed by the raw notifier; timeout/missing header do not undo commit.
    pub(crate) fn notify_committed_image_update(&self, image_id: &[u8]) -> i32 {
        committed_notify_status(self.notify_image_update(image_id))
    }

    /// The committed-update wrapper for an explicit header object name
    /// (format 1: `<name>.rbd`).
    pub(crate) fn notify_committed_image_object(&self, name: &CStr) -> i32 {
        committed_notify_status(self.notify_image_object(name))
    }

    /// Notify one metadata object, freeing replies through the owning provider.
    pub fn notify_metadata_object(&self, name: &CStr, payload: &[u8], timeout_ms: u64) -> i32 {
        let Ok(length) = i32::try_from(payload.len()) else {
            return -libc::E2BIG;
        };
        let notify = self.owner.fns.notify;
        let free = self.owner.fns.notify_free;
        let mut reply = ptr::null_mut();
        let mut reply_length = 0;
        let status = unsafe {
            notify(
                self.owner.metadata,
                name.as_ptr(),
                payload.as_ptr().cast(),
                length,
                timeout_ms,
                &mut reply,
                &mut reply_length,
            )
        };
        if !reply.is_null() {
            unsafe { free(reply) }
        }
        if status == -libc::ETIMEDOUT && timeout_ms != 0 {
            diag!(
                "WARNING TIMEOUT RBD metadata notify exceeded {}s (object={:?})",
                timeout_ms as f64 / 1000.0,
                name
            );
        }
        status
    }

    /// Atomically assert the current header lease and remove its header object.
    /// The class result is kept distinct from an OSD-level ENOENT: only the
    /// latter proves that the exact header target is already absent.
    pub(crate) fn remove_header_asserted(
        &self,
        image_id: &[u8],
        assertion: &[u8],
    ) -> Result<bool, i32> {
        let name = CString::new([b"rbd_header.".as_slice(), image_id].concat())
            .map_err(|_| -libc::EINVAL)?;
        let fns = unsafe { HeaderRemoveProviderFns::load(&self.symbols) }
            .map_err(crate::image_api::context_errno)?;
        submit_asserted_header_remove(fns, self.owner.metadata, &name, assertion)
    }

    /// Remove a featureless header only at the exact version observed with its
    /// decoded metadata. This preserves owner-free images without claiming a
    /// class lease and makes replacement/concurrent header mutation fail.
    pub(crate) fn remove_header_versioned(
        &self,
        image_id: &[u8],
        version: u64,
    ) -> Result<bool, i32> {
        let name = CString::new([b"rbd_header.".as_slice(), image_id].concat())
            .map_err(|_| -libc::EINVAL)?;
        let fns = unsafe { HeaderRemoveProviderFns::load(&self.symbols) }
            .map_err(crate::image_api::context_errno)?;
        submit_versioned_header_remove(fns, self.owner.metadata, &name, version)
    }

    /// Create a reusable lane in the image's selected data pool and namespace.
    /// Each lane owns its ioctx and can hold its SnapContext across writes.
    pub fn new_write_lane(&self, watch: &HeaderWatch) -> Result<WriteLane, ContextError> {
        if !watch.matches_context(self) {
            return Err(ContextError::InvalidInput);
        }
        let cluster = unsafe { (self.owner.fns.get_cluster)(self.owner.data) };
        if cluster.is_null() {
            return Err(ContextError::InvalidInput);
        }
        let namespace = CString::new(self.owner.namespace.as_slice())
            .map_err(|_| ContextError::InvalidNamespace)?;
        let sparse = unsafe { SparseFns::load(&self.symbols) }?;
        let mut io = ptr::null_mut();
        let status = unsafe { (self.owner.fns.create2)(cluster, self.owner.data_pool, &mut io) };
        if status != 0 || io.is_null() {
            if !io.is_null() {
                unsafe { (self.owner.fns.destroy)(io) };
            }
            return Err(if status < 0 {
                ContextError::Remote(status)
            } else {
                ContextError::InvalidInput
            });
        }
        unsafe { (self.owner.fns.set_namespace)(io, namespace.as_ptr()) };
        Ok(WriteLane {
            io,
            destroy: self.owner.fns.destroy,
            sparse,
            set_write_context: self.owner.fns.set_write_context,
            watch_token: watch.registration_token(),
            selected: None,
            migration_snapc_guard: None,
            last_migration_guard_failed: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

    #[test]
    fn unchanged_guard_restarts_only_on_its_own_concurrent_mutation() {
        assert_eq!(unchanged_guard_outcome(0, true, false), Ok(true));
        for status in [-libc::ERANGE, -libc::EOVERFLOW, -libc::ENOENT] {
            assert_eq!(unchanged_guard_outcome(status, true, false), Ok(false));
        }
        assert_eq!(
            unchanged_guard_outcome(-libc::EEXIST, false, false),
            Ok(false)
        );
        // An exclusive create never restarts on a version-style error, and a
        // version guard never treats EEXIST as a concurrent mutation.
        assert_eq!(
            unchanged_guard_outcome(-libc::ERANGE, false, false),
            Err(-libc::ERANGE)
        );
        assert_eq!(
            unchanged_guard_outcome(-libc::EEXIST, true, false),
            Err(-libc::EEXIST)
        );
        // The migration SnapContext guard also reports ERANGE: an error.
        assert_eq!(
            unchanged_guard_outcome(-libc::ERANGE, true, true),
            Err(-libc::ERANGE)
        );
        assert_eq!(
            unchanged_guard_outcome(-libc::EIO, true, false),
            Err(-libc::EIO)
        );
    }

    static SET_CALLS: AtomicUsize = AtomicUsize::new(0);
    static WRITE_CALLS: AtomicUsize = AtomicUsize::new(0);
    static DESTROYS: AtomicUsize = AtomicUsize::new(0);
    static HEADER_ASSERT_RESULT: AtomicI32 = AtomicI32::new(0);

    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    struct HeaderRemoveOp {
        steps: Vec<&'static str>,
        assertion: Vec<u8>,
        version: Option<u64>,
    }

    #[derive(Default)]
    struct HeaderRemoveIo {
        operation_status: i32,
        objects: Vec<Vec<u8>>,
        operations: Vec<HeaderRemoveOp>,
    }

    unsafe extern "C" fn header_remove_create() -> *mut c_void {
        Box::into_raw(Box::new(HeaderRemoveOp::default())).cast()
    }
    unsafe extern "C" fn header_remove_release(op: *mut c_void) {
        unsafe { drop(Box::from_raw(op.cast::<HeaderRemoveOp>())) };
    }
    unsafe extern "C" fn header_remove_exec(
        op: *mut c_void,
        class: *const c_char,
        method: *const c_char,
        assertion: *const c_char,
        length: usize,
        status: *mut i32,
    ) {
        assert_eq!(unsafe { CStr::from_ptr(class) }.to_bytes(), b"lock");
        assert_eq!(
            unsafe { CStr::from_ptr(method) }.to_bytes(),
            b"assert_locked"
        );
        let op = unsafe { &mut *op.cast::<HeaderRemoveOp>() };
        op.steps.push("assert_locked");
        op.assertion =
            unsafe { std::slice::from_raw_parts(assertion.cast::<u8>(), length) }.to_vec();
        unsafe { status.write(HEADER_ASSERT_RESULT.load(Ordering::SeqCst)) };
    }
    unsafe extern "C" fn header_remove_step(op: *mut c_void) {
        let op = unsafe { &mut *op.cast::<HeaderRemoveOp>() };
        assert!(op.steps == ["assert_locked"] || op.steps == ["assert_version"]);
        op.steps.push("remove");
    }
    unsafe extern "C" fn header_remove_assert_version(op: *mut c_void, version: u64) {
        let op = unsafe { &mut *op.cast::<HeaderRemoveOp>() };
        assert!(op.steps.is_empty());
        op.steps.push("assert_version");
        op.version = Some(version);
    }
    unsafe extern "C" fn header_remove_operate(
        op: *mut c_void,
        io: *mut c_void,
        object: *const c_char,
        _time: *mut libc::time_t,
        _flags: i32,
    ) -> i32 {
        let io = unsafe { &mut *io.cast::<HeaderRemoveIo>() };
        io.objects
            .push(unsafe { CStr::from_ptr(object) }.to_bytes().to_vec());
        io.operations
            .push(std::mem::take(unsafe { &mut *op.cast::<HeaderRemoveOp>() }));
        io.operation_status
    }

    fn header_remove_fns() -> HeaderRemoveProviderFns {
        HeaderRemoveProviderFns {
            create: header_remove_create,
            release: header_remove_release,
            exec: header_remove_exec,
            assert_version: header_remove_assert_version,
            remove: header_remove_step,
            operate: header_remove_operate,
        }
    }

    #[test]
    fn guarded_header_remove_asserts_lease_before_same_op_remove() {
        HEADER_ASSERT_RESULT.store(0, Ordering::SeqCst);
        let mut io = HeaderRemoveIo::default();
        let assertion = [1, 2, 3, 4];
        assert_eq!(
            submit_asserted_header_remove(
                header_remove_fns(),
                (&mut io as *mut HeaderRemoveIo).cast(),
                c"rbd_header.image",
                &assertion,
            ),
            Ok(true)
        );
        assert_eq!(io.objects, [b"rbd_header.image".to_vec()]);
        assert_eq!(
            io.operations,
            [HeaderRemoveOp {
                steps: vec!["assert_locked", "remove"],
                assertion: assertion.to_vec(),
                version: None,
            }]
        );

        // A missing lock/class assertion is not confused with an OSD-level
        // missing header, even though both can report ENOENT.
        HEADER_ASSERT_RESULT.store(-libc::ENOENT, Ordering::SeqCst);
        let mut io = HeaderRemoveIo {
            operation_status: -libc::ENOENT,
            ..HeaderRemoveIo::default()
        };
        assert_eq!(
            submit_asserted_header_remove(
                header_remove_fns(),
                (&mut io as *mut HeaderRemoveIo).cast(),
                c"rbd_header.image",
                &assertion,
            ),
            Err(-libc::ENOENT)
        );
        assert_eq!(io.operations[0].steps, ["assert_locked", "remove"]);

        HEADER_ASSERT_RESULT.store(-libc::EBUSY, Ordering::SeqCst);
        let mut io = HeaderRemoveIo::default();
        assert_eq!(
            submit_asserted_header_remove(
                header_remove_fns(),
                (&mut io as *mut HeaderRemoveIo).cast(),
                c"rbd_header.image",
                &assertion,
            ),
            Err(-libc::EBUSY)
        );

        HEADER_ASSERT_RESULT.store(0, Ordering::SeqCst);
        let mut io = HeaderRemoveIo {
            operation_status: -libc::ENOENT,
            ..HeaderRemoveIo::default()
        };
        assert_eq!(
            submit_asserted_header_remove(
                header_remove_fns(),
                (&mut io as *mut HeaderRemoveIo).cast(),
                c"rbd_header.image",
                &assertion,
            ),
            Ok(false)
        );
    }

    #[test]
    fn featureless_header_remove_asserts_the_observed_version_in_same_op() {
        let mut io = HeaderRemoveIo::default();
        assert_eq!(
            submit_versioned_header_remove(
                header_remove_fns(),
                (&mut io as *mut HeaderRemoveIo).cast(),
                c"rbd_header.image",
                91,
            ),
            Ok(true)
        );
        assert_eq!(io.objects, [b"rbd_header.image".to_vec()]);
        assert_eq!(
            io.operations,
            [HeaderRemoveOp {
                steps: vec!["assert_version", "remove"],
                assertion: Vec::new(),
                version: Some(91),
            }]
        );

        let mut io = HeaderRemoveIo {
            operation_status: -libc::ERANGE,
            ..HeaderRemoveIo::default()
        };
        assert_eq!(
            submit_versioned_header_remove(
                header_remove_fns(),
                (&mut io as *mut HeaderRemoveIo).cast(),
                c"rbd_header.image",
                91,
            ),
            Err(-libc::ERANGE)
        );
        let mut io = HeaderRemoveIo {
            operation_status: -libc::ENOENT,
            ..HeaderRemoveIo::default()
        };
        assert_eq!(
            submit_versioned_header_remove(
                header_remove_fns(),
                (&mut io as *mut HeaderRemoveIo).cast(),
                c"rbd_header.image",
                91,
            ),
            Ok(false)
        );
    }

    #[derive(Default)]
    struct TrimOp {
        steps: Vec<&'static str>,
        expected: Vec<u8>,
        offset: u64,
        end: Option<u64>,
        deferred_guard_result: Option<usize>,
    }

    #[derive(Default)]
    struct TrimIo {
        contexts: Vec<ImageSnapContext>,
        operations: Vec<TrimOp>,
        result: i32,
        reject_context: bool,
    }

    unsafe extern "C" fn trim_create() -> *mut c_void {
        Box::into_raw(Box::new(TrimOp::default())).cast()
    }
    unsafe extern "C" fn trim_release(op: *mut c_void) {
        unsafe { drop(Box::from_raw(op.cast::<TrimOp>())) };
    }
    unsafe extern "C" fn trim_compare(
        op: *mut c_void,
        input: *const c_char,
        length: usize,
        offset: u64,
        _result: *mut i32,
    ) {
        let op = unsafe { &mut *op.cast::<TrimOp>() };
        op.steps.push("compare");
        op.expected = unsafe { std::slice::from_raw_parts(input.cast::<u8>(), length) }.to_vec();
        op.offset = offset;
    }
    unsafe extern "C" fn trim_remove(op: *mut c_void) {
        let op = unsafe { &mut *op.cast::<TrimOp>() };
        assert_eq!(op.steps, ["compare"]);
        op.steps.push("remove");
    }
    unsafe extern "C" fn trim_truncate(op: *mut c_void, end: u64) {
        let op = unsafe { &mut *op.cast::<TrimOp>() };
        assert_eq!(op.steps, ["compare"]);
        op.steps.push("truncate");
        op.end = Some(end);
    }
    unsafe extern "C" fn trim_operate(
        op: *mut c_void,
        io: *mut c_void,
        _object: *const c_char,
        _time: *mut libc::time_t,
        _flags: i32,
    ) -> i32 {
        let io = unsafe { &mut *io.cast::<TrimIo>() };
        let op = unsafe { &mut *op.cast::<TrimOp>() };
        if let Some(result) = op.deferred_guard_result.take() {
            unsafe { *(result as *mut i32) = -libc::ERANGE };
        }
        io.operations.push(std::mem::take(op));
        io.result
    }
    unsafe extern "C" fn trim_context(
        io: *mut c_void,
        sequence: u64,
        ids: *mut u64,
        count: i32,
    ) -> i32 {
        let io = unsafe { &mut *io.cast::<TrimIo>() };
        if io.reject_context {
            return -libc::EIO;
        }
        let ids = if count == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(ids, count as usize) }.to_vec()
        };
        io.contexts.push(ImageSnapContext { sequence, ids });
        0
    }
    // The fixture ioctx is borrowed stack storage, not a provider allocation.
    unsafe extern "C" fn trim_destroy(_io: *mut c_void) {}

    unsafe extern "C" fn replace_guard(
        op: *mut c_void,
        class: *const c_char,
        method: *const c_char,
        payload: *const c_char,
        length: usize,
        _result: *mut i32,
    ) {
        assert_eq!(unsafe { CStr::from_ptr(class) }, c"rbd");
        assert_eq!(unsafe { CStr::from_ptr(method) }, c"assert_snapc_seq");
        let bytes = unsafe { std::slice::from_raw_parts(payload.cast::<u8>(), length) };
        assert_eq!(bytes, [21, 0, 0, 0, 0, 0, 0, 0, 0]);
        unsafe { &mut *op.cast::<TrimOp>() }.steps.push("guard");
    }
    unsafe extern "C" fn copyup_exec(
        op: *mut c_void,
        class: *const c_char,
        method: *const c_char,
        payload: *const c_char,
        length: usize,
        status: *mut i32,
    ) {
        assert_eq!(unsafe { CStr::from_ptr(class) }, c"rbd");
        assert_eq!(unsafe { CStr::from_ptr(method) }, c"copyup");
        let op = unsafe { &mut *op.cast::<TrimOp>() };
        op.steps.push("copyup");
        op.expected = if length == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(payload.cast::<u8>(), length) }.to_vec()
        };
        unsafe { status.write(0) };
    }
    unsafe extern "C" fn local_reject_guard(
        op: *mut c_void,
        _class: *const c_char,
        _method: *const c_char,
        _payload: *const c_char,
        _length: usize,
        result: *mut i32,
    ) {
        assert_eq!(unsafe { *result }, 0);
        unsafe { &mut *op.cast::<TrimOp>() }.deferred_guard_result = Some(result as usize);
    }
    unsafe extern "C" fn replace_remove(op: *mut c_void) {
        unsafe { &mut *op.cast::<TrimOp>() }.steps.push("remove");
    }
    unsafe extern "C" fn replace_create(op: *mut c_void, exclusive: i32, category: *const c_char) {
        assert_eq!(exclusive, 0);
        assert!(category.is_null());
        unsafe { &mut *op.cast::<TrimOp>() }.steps.push("create");
    }
    unsafe extern "C" fn replace_truncate(op: *mut c_void, end: u64) {
        let op = unsafe { &mut *op.cast::<TrimOp>() };
        op.steps.push("truncate");
        op.end = Some(end);
    }
    unsafe extern "C" fn replace_write(
        op: *mut c_void,
        data: *const c_char,
        length: usize,
        offset: u64,
    ) {
        let op = unsafe { &mut *op.cast::<TrimOp>() };
        op.steps.push("write");
        op.expected = unsafe { std::slice::from_raw_parts(data.cast(), length) }.to_vec();
        op.offset = offset;
    }

    #[test]
    fn migration_revision_replace_is_atomic_and_empty_whiteout_is_created() {
        let mut io = TrimIo::default();
        let mut lane = WriteLane {
            io: (&mut io as *mut TrimIo).cast(),
            destroy: trim_destroy,
            sparse: SparseFns {
                create: trim_create,
                release: trim_release,
                op_zero: fake_op_zero,
                op_create: replace_create,
                op_assert_exists: fake_op_assert,
                op_remove: replace_remove,
                op_truncate: replace_truncate,
                op_writesame: fake_op_writesame,
                op_cmpext: trim_compare,
                op_write: replace_write,
                op_exec: replace_guard,
                operate: trim_operate,
                snap_rollback_object: fake_snap_rollback_object,
                op_assert_version: fake_op_assert_version,
                read: fake_read,
                last_version: fake_last_version,
            },
            set_write_context: trim_context,
            watch_token: 1,
            selected: None,
            migration_snapc_guard: None,
            last_migration_guard_failed: false,
        };
        let context = ImageSnapContext {
            sequence: 21,
            ids: vec![21, 11],
        };
        assert_eq!(
            lane.migration_revision_with_context(c"child", &context, Some(b"version")),
            0
        );
        assert_eq!(io.operations.len(), 1);
        assert_eq!(
            io.operations[0].steps,
            ["guard", "create", "truncate", "write"]
        );
        assert_eq!(io.operations[0].expected, b"version");
        assert_eq!(io.operations[0].end, Some(0));
        assert_eq!(io.contexts.as_slice(), std::slice::from_ref(&context));
        assert_eq!(
            lane.migration_revision_with_context(c"child", &context, Some(&[])),
            0
        );
        assert_eq!(io.operations[1].steps, ["guard", "create", "truncate"]);
        assert_eq!(
            lane.migration_revision_with_context(c"child", &context, None),
            0
        );
        assert_eq!(io.operations[2].steps, ["guard", "remove"]);
        assert_eq!(lane.guarded_status(-libc::ERANGE, 0), -libc::ERANGE);
        assert!(!lane.take_migration_guard_failure());
        assert_eq!(
            lane.guarded_status(-libc::ERANGE, -libc::ERANGE),
            -libc::ERANGE
        );
        assert!(lane.take_migration_guard_failure());
        assert!(!lane.take_migration_guard_failure());
        io.result = -libc::ERANGE;
        assert_eq!(
            lane.migration_revision_with_context(c"child", &context, Some(b"competing")),
            -libc::ERANGE
        );
        assert_eq!(io.operations.len(), 4);
        io.result = -libc::EIO;
        assert_eq!(
            lane.migration_revision_with_context(c"child", &context, Some(b"failed")),
            -libc::EIO
        );
        assert_eq!(io.operations.len(), 5);
        io.result = 0;
        lane.sparse.op_exec = local_reject_guard;
        assert_eq!(
            lane.migration_revision_with_context(c"child", &context, Some(b"guarded")),
            -libc::ERANGE
        );
        assert_eq!(io.operations.len(), 6);
        io.reject_context = true;
        let next = ImageSnapContext {
            sequence: 22,
            ids: vec![22, 21, 11],
        };
        assert_eq!(
            lane.migration_revision_with_context(c"child", &next, Some(b"unsubmitted")),
            -libc::EIO
        );
        assert_eq!(io.operations.len(), 6);
    }

    #[test]
    fn empty_copyup_and_mutation_share_the_current_snapshot_transaction() {
        let mut io = TrimIo::default();
        let mut lane = WriteLane {
            io: (&mut io as *mut TrimIo).cast(),
            destroy: trim_destroy,
            sparse: SparseFns {
                create: trim_create,
                release: trim_release,
                op_zero: fake_op_zero,
                op_create: fake_op_create,
                op_assert_exists: fake_op_assert,
                op_remove: replace_remove,
                op_truncate: replace_truncate,
                op_writesame: fake_op_writesame,
                op_cmpext: trim_compare,
                op_write: replace_write,
                op_exec: copyup_exec,
                operate: trim_operate,
                snap_rollback_object: fake_snap_rollback_object,
                op_assert_version: fake_op_assert_version,
                read: fake_read,
                last_version: fake_last_version,
            },
            set_write_context: trim_context,
            watch_token: 1,
            selected: None,
            migration_snapc_guard: None,
            last_migration_guard_failed: false,
        };
        let context = ImageSnapContext {
            sequence: 21,
            ids: vec![21, 11],
        };
        assert_eq!(
            lane.empty_copyup_op_admitted(c"child", &context, |fns, op| unsafe {
                (fns.op_write)(op, c"data".as_ptr(), 4, 7)
            }),
            0
        );
        assert_eq!(io.contexts.as_slice(), std::slice::from_ref(&context));
        assert_eq!(io.operations[0].steps, ["copyup", "write"]);
        assert_eq!(io.operations[0].expected, b"data");
        assert_eq!(io.operations[0].offset, 7);
        io.result = -libc::EIO;
        assert_eq!(
            lane.empty_copyup_op_admitted(c"child", &context, |fns, op| unsafe {
                (fns.op_truncate)(op, 0)
            }),
            -libc::EIO
        );
        assert_eq!(io.operations[1].steps, ["copyup", "truncate"]);
    }

    #[test]
    fn copyup_sends_short_and_empty_raw_parent_bytes_under_blank_snap_context() {
        let mut io = TrimIo::default();
        let mut lane = WriteLane {
            io: (&mut io as *mut TrimIo).cast(),
            destroy: trim_destroy,
            sparse: SparseFns {
                create: trim_create,
                release: trim_release,
                op_zero: fake_op_zero,
                op_create: fake_op_create,
                op_assert_exists: fake_op_assert,
                op_remove: trim_remove,
                op_truncate: trim_truncate,
                op_writesame: fake_op_writesame,
                op_cmpext: trim_compare,
                op_write: replace_write,
                op_exec: copyup_exec,
                operate: trim_operate,
                snap_rollback_object: fake_snap_rollback_object,
                op_assert_version: fake_op_assert_version,
                read: fake_read,
                last_version: fake_last_version,
            },
            set_write_context: trim_context,
            watch_token: 1,
            selected: None,
            migration_snapc_guard: None,
            last_migration_guard_failed: false,
        };
        assert_eq!(lane.copyup_object_admitted(c"child", b"prefix"), 0);
        assert_eq!(lane.copyup_object_admitted(c"empty", &[]), 0);
        assert_eq!(io.contexts.len(), 1);
        assert!(
            io.contexts
                .iter()
                .all(|context| { context.sequence == 0 && context.ids.is_empty() })
        );
        assert_eq!(io.operations.len(), 2);
        assert_eq!(io.operations[0].steps, ["copyup"]);
        assert_eq!(io.operations[0].expected, b"prefix");
        assert_eq!(io.operations[1].steps, ["copyup"]);
        assert!(io.operations[1].expected.is_empty());
    }

    #[test]
    fn local_write_exposes_only_causal_snapc_guard_erange() {
        let mut io = TrimIo::default();
        let mut lane = WriteLane {
            io: (&mut io as *mut TrimIo).cast(),
            destroy: trim_destroy,
            sparse: SparseFns {
                create: trim_create,
                release: trim_release,
                op_zero: fake_op_zero,
                op_create: replace_create,
                op_assert_exists: fake_op_assert,
                op_remove: replace_remove,
                op_truncate: replace_truncate,
                op_writesame: fake_op_writesame,
                op_cmpext: trim_compare,
                op_write: replace_write,
                op_exec: local_reject_guard,
                operate: trim_operate,
                snap_rollback_object: fake_snap_rollback_object,
                op_assert_version: fake_op_assert_version,
                read: fake_read,
                last_version: fake_last_version,
            },
            set_write_context: trim_context,
            watch_token: 1,
            selected: None,
            migration_snapc_guard: Some(21),
            last_migration_guard_failed: false,
        };
        let context = ImageSnapContext {
            sequence: 21,
            ids: vec![21, 11],
        };
        assert_eq!(
            lane.write_object_with_context(c"child", &context, &[&b"local"[..]], 0),
            -libc::ERANGE
        );
        assert!(lane.take_migration_guard_failure());
        assert!(!lane.take_migration_guard_failure());

        lane.sparse.op_exec = fake_op_exec;
        io.result = -libc::ERANGE;
        assert_eq!(
            lane.write_object_with_context(c"child", &context, &[&b"provider"[..]], 0),
            -libc::ERANGE
        );
        assert!(!lane.take_migration_guard_failure());
    }

    #[test]
    fn zero_tail_trim_is_one_atomic_compare_and_mutation_with_current_context() {
        let mut io = TrimIo::default();
        let mut lane = WriteLane {
            io: (&mut io as *mut TrimIo).cast(),
            destroy: trim_destroy,
            sparse: SparseFns {
                create: trim_create,
                release: trim_release,
                op_zero: fake_op_zero,
                op_create: fake_op_create,
                op_assert_exists: fake_op_assert,
                op_remove: trim_remove,
                op_truncate: trim_truncate,
                op_writesame: fake_op_writesame,
                op_cmpext: trim_compare,
                op_write: fake_op_write,
                op_exec: fake_op_exec,
                operate: trim_operate,
                snap_rollback_object: fake_snap_rollback_object,
                op_assert_version: fake_op_assert_version,
                read: fake_read,
                last_version: fake_last_version,
            },
            set_write_context: trim_context,
            watch_token: 1,
            selected: None,
            migration_snapc_guard: None,
            last_migration_guard_failed: false,
        };
        let mut context = ImageSnapContext {
            sequence: 11,
            ids: vec![11, 7],
        };
        let tail = [0u8; 4096];
        assert_eq!(
            lane.compare_trim_with_context(c"child", &context, &tail, 4096, true),
            CompareWriteOutcome::Written
        );
        assert_eq!(io.contexts, [context.clone()]);
        assert_eq!(io.operations.len(), 1);
        assert_eq!(io.operations[0].steps, ["compare", "truncate"]);
        assert_eq!(io.operations[0].end, Some(4096));
        assert_eq!(io.operations[0].offset, 4096);
        assert_eq!(io.operations[0].expected, tail);
        context.sequence = 12;
        context.ids.insert(0, 12);
        assert_eq!(
            lane.compare_trim_with_context(c"child", &context, &tail, 0, true),
            CompareWriteOutcome::Written
        );
        assert_eq!(io.contexts.last(), Some(&context));
        assert_eq!(io.operations[1].steps, ["compare", "remove"]);
        assert_eq!(
            lane.compare_trim_with_context(c"child", &context, &tail, 0, false),
            CompareWriteOutcome::Written
        );
        assert_eq!(io.operations[2].steps, ["compare", "truncate"]);
        assert_eq!(io.operations[2].end, Some(0));
        io.result = opwire::errno::cmpext_mismatch(7000);
        assert_eq!(
            lane.compare_trim_with_context(c"child", &context, &tail, 0, true),
            CompareWriteOutcome::Mismatch(7000)
        );
        io.result = -libc::EACCES;
        assert_eq!(
            lane.compare_trim_with_context(c"child", &context, &tail, 0, true),
            CompareWriteOutcome::Failed(-libc::EACCES)
        );
        let submitted = io.operations.len();
        io.reject_context = true;
        context.sequence = 13;
        context.ids.insert(0, 13);
        assert_eq!(
            lane.compare_trim_with_context(c"child", &context, &tail, 0, true),
            CompareWriteOutcome::Failed(-libc::EIO)
        );
        assert_eq!(
            lane.compare_trim_with_context(c"child", &context, &[], 0, true),
            CompareWriteOutcome::Failed(-libc::EINVAL)
        );
        assert_eq!(io.operations.len(), submitted);
    }

    unsafe extern "C" fn fake_create() -> *mut c_void {
        Box::into_raw(Box::new(0u8)).cast()
    }
    unsafe extern "C" fn fake_release(op: *mut c_void) {
        unsafe { drop(Box::from_raw(op.cast::<u8>())) };
    }
    unsafe extern "C" fn fake_op_create(
        _op: *mut c_void,
        _exclusive: i32,
        _category: *const c_char,
    ) {
    }
    unsafe extern "C" fn fake_op_assert(_op: *mut c_void) {}
    unsafe extern "C" fn fake_op_truncate(_op: *mut c_void, _length: u64) {}
    unsafe extern "C" fn fake_op_writesame(
        _op: *mut c_void,
        _data: *const c_char,
        _length: usize,
        _total: usize,
        _offset: u64,
    ) {
    }
    unsafe extern "C" fn fake_op_zero(_op: *mut c_void, _offset: u64, _len: u64) {}
    unsafe extern "C" fn fake_op_cmpext(
        _op: *mut c_void,
        _input: *const c_char,
        _length: usize,
        _offset: u64,
        _result: *mut i32,
    ) {
    }
    unsafe extern "C" fn fake_op_write(
        _op: *mut c_void,
        input: *const c_char,
        length: usize,
        offset: u64,
    ) {
        assert_eq!(
            unsafe { std::slice::from_raw_parts(input.cast::<u8>(), length) },
            b"bytes"
        );
        assert_eq!(offset, 42);
        WRITE_CALLS.fetch_add(1, Ordering::SeqCst);
    }
    unsafe extern "C" fn fake_operate(
        _op: *mut c_void,
        _io: *mut c_void,
        _object: *const c_char,
        _time: *mut libc::time_t,
        _flags: i32,
    ) -> i32 {
        0
    }

    unsafe extern "C" fn fake_op_exec(
        _op: *mut c_void,
        _class: *const c_char,
        _method: *const c_char,
        _payload: *const c_char,
        _len: usize,
        _status: *mut i32,
    ) {
    }

    unsafe extern "C" fn fake_op_assert_version(_op: *mut c_void, _version: u64) {}

    unsafe extern "C" fn fake_read(
        _io: *mut c_void,
        _object: *const c_char,
        _buffer: *mut c_char,
        _length: usize,
        _offset: u64,
    ) -> i32 {
        -libc::ENOENT
    }

    unsafe extern "C" fn fake_last_version(_io: *mut c_void) -> u64 {
        0
    }

    unsafe extern "C" fn fake_snap_rollback_object(
        _io: *mut c_void,
        _object: *const c_char,
        _snapshot_id: u64,
    ) -> i32 {
        0
    }

    unsafe extern "C" fn destroy(io: *mut c_void) {
        unsafe { drop(Box::from_raw(io.cast::<u8>())) };
        DESTROYS.fetch_add(1, Ordering::SeqCst);
    }

    unsafe extern "C" fn set_context(
        _io: *mut c_void,
        sequence: u64,
        ids: *mut u64,
        count: i32,
    ) -> i32 {
        if sequence == 6 {
            return -libc::EIO;
        }
        assert_eq!(
            unsafe { std::slice::from_raw_parts(ids, count as usize) },
            &[5, 3]
        );
        SET_CALLS.fetch_add(1, Ordering::SeqCst);
        0
    }

    #[test]
    fn lane_reuses_snapshot_context_and_failed_selection_submits_no_write() {
        SET_CALLS.store(0, Ordering::SeqCst);
        WRITE_CALLS.store(0, Ordering::SeqCst);
        DESTROYS.store(0, Ordering::SeqCst);
        let mut lane = WriteLane {
            io: Box::into_raw(Box::new(0u8)).cast(),
            destroy,
            sparse: SparseFns {
                create: fake_create,
                release: fake_release,
                op_zero: fake_op_zero,
                op_create: fake_op_create,
                op_assert_exists: fake_op_assert,
                op_remove: fake_op_assert,
                op_truncate: fake_op_truncate,
                op_writesame: fake_op_writesame,
                op_cmpext: fake_op_cmpext,
                op_write: fake_op_write,
                op_exec: fake_op_exec,
                operate: fake_operate,
                snap_rollback_object: fake_snap_rollback_object,
                op_assert_version: fake_op_assert_version,
                read: fake_read,
                last_version: fake_last_version,
            },
            set_write_context: set_context,
            watch_token: 1,
            selected: None,
            migration_snapc_guard: None,
            last_migration_guard_failed: false,
        };
        let object = c"rbd_data.image.0";
        let context = ImageSnapContext {
            sequence: 5,
            ids: vec![5, 3],
        };
        assert_eq!(
            lane.write_object_with_context(object, &context, &[&b"bytes"[..]], 42),
            0
        );
        assert_eq!(
            lane.write_object_with_context(object, &context, &[&b"bytes"[..]], 42),
            0
        );
        assert_eq!(SET_CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(WRITE_CALLS.load(Ordering::SeqCst), 2);
        let rejected = ImageSnapContext {
            sequence: 6,
            ids: vec![5, 3],
        };
        assert_eq!(
            lane.write_object_with_context(object, &rejected, &[&b"bytes"[..]], 42),
            -libc::EIO
        );
        assert_eq!(WRITE_CALLS.load(Ordering::SeqCst), 2);
        assert_eq!(
            lane.write_object_with_context(object, &context, &[&b"bytes"[..]], 42),
            0
        );
        assert_eq!(SET_CALLS.load(Ordering::SeqCst), 1);
        let invalid = ImageSnapContext {
            sequence: 5,
            ids: vec![3, 5],
        };
        assert_eq!(
            lane.write_object_with_context(object, &invalid, &[&b"bytes"[..]], 42),
            -libc::EINVAL
        );
        assert_eq!(WRITE_CALLS.load(Ordering::SeqCst), 3);
        drop(lane);
        assert_eq!(DESTROYS.load(Ordering::SeqCst), 1);
    }
}
