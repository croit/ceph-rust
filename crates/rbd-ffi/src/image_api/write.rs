// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Experimental writable C image entry points for supported flat heads.

#[cfg(feature = "experimental-aio")]
use super::CallbackPin;
#[cfg(feature = "experimental-aio")]
use super::aio_read::Iovec;
use super::{ImageHandle, context_errno, open_read_only_with_pair};
#[cfg(feature = "experimental-aio")]
use crate::aio_completion::Ticket;
use crate::{
    FlatImageWriter,
    flat_writer::{DataRequest, OpenRefusal},
    rados_context::RadosContextPair,
};
#[cfg(feature = "experimental-aio")]
use std::sync::Condvar;
use std::{
    ffi::{CStr, c_char, c_int, c_void},
    ptr,
    sync::{Arc, Mutex},
};

/// Probe provider sparse-read results for diagnostic parity tests.
///
/// # Safety
/// `io` and `object` must be live; the outputs must be writable for the
/// declared capacity, and must not alias the provider's inputs.
#[cfg(all(
    feature = "lab-diagnostics",
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64"
))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_lab_sparse_probe(
    io: *mut c_void,
    object: *const c_char,
    offset: u64,
    length: usize,
    first_offset: *mut u64,
    first_length: *mut u64,
    data: *mut u8,
    capacity: usize,
    data_length: *mut usize,
) -> c_int {
    if io.is_null()
        || object.is_null()
        || first_offset.is_null()
        || first_length.is_null()
        || data_length.is_null()
        || (capacity != 0 && data.is_null())
    {
        return -libc::EINVAL;
    }
    let object = unsafe { std::ffi::CStr::from_ptr(object) };
    let (extents, packed) =
        match crate::rados_context::sparse_read::query(io, object, offset, length) {
            Ok(value) => value,
            Err(status) => return status,
        };
    if packed.len() > capacity {
        return -libc::ERANGE;
    }
    let count = match c_int::try_from(extents.len()) {
        Ok(count) => count,
        Err(_) => return -libc::EOVERFLOW,
    };
    if !packed.is_empty() {
        unsafe { std::ptr::copy_nonoverlapping(packed.as_ptr(), data, packed.len()) };
    }
    let (start, span) = extents.first().copied().unwrap_or((0, 0));
    unsafe {
        first_offset.write(start);
        first_length.write(span);
        data_length.write(packed.len());
    }
    count
}

unsafe fn open(
    io: *mut c_void,
    selector: *const c_char,
    image: *mut *mut c_void,
    snap_name: *const c_char,
    by_id: bool,
) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    if io.is_null() || selector.is_null() {
        return -libc::EINVAL;
    }
    let selector = unsafe { CStr::from_ptr(selector) }.to_bytes();
    let contexts = match unsafe { RadosContextPair::duplicate_from(io) } {
        Ok(contexts) => contexts,
        Err(error) => return context_errno(error),
    };
    let reader_contexts = match unsafe { RadosContextPair::duplicate_from(io) } {
        Ok(contexts) => Some(contexts),
        Err(error) => return context_errno(error),
    };
    let snapshot = (!snap_name.is_null()).then(|| unsafe { CStr::from_ptr(snap_name) }.to_bytes());
    let handle = match open_public(contexts, reader_contexts, selector, snapshot, by_id) {
        Ok(handle) => handle,
        Err(status) => return status,
    };
    unsafe { image.write(Box::into_raw(handle).cast()) };
    0
}

/// [`open_with_pairs`] for the public image handles: reads the client cache
/// options (internal handles never early-acknowledge).
pub(crate) fn open_public(
    contexts: RadosContextPair,
    reader_contexts: Option<RadosContextPair>,
    selector: &[u8],
    snapshot: Option<&[u8]>,
    by_id: bool,
) -> Result<Box<ImageHandle>, c_int> {
    let handle = open_with_pairs(contexts, reader_contexts, selector, snapshot, by_id)?;
    super::config::configure_client_cache(&handle);
    Ok(handle)
}

/// Whether a refused writable open is served through the read-only view
/// instead: only a snapshot-selected open, and only for a refusal the
/// read-only view does not depend on ([`OpenRefusal::serves_snapshot_read`]:
/// the MIGRATING header, `-EROFS` as stock, and a missing writer capability,
/// `-EOPNOTSUPP`). A PREPARING migration destination (`WritePurpose::validate`,
/// stock retries its refresh without bound, migration-lifecycle.md R11) keeps
/// its `-EROFS`.
fn snapshot_fallback(refusal: OpenRefusal, snapshot_selected: bool) -> bool {
    snapshot_selected && refusal.serves_snapshot_read()
}

/// Build an image after the caller has taken ownership of all needed ioctxs.
/// The result is not published until the watch and readable view both exist.
pub(crate) fn open_with_pairs(
    contexts: RadosContextPair,
    reader_contexts: Option<RadosContextPair>,
    selector: &[u8],
    snapshot: Option<&[u8]>,
    by_id: bool,
) -> Result<Box<ImageHandle>, c_int> {
    let reader_contexts = reader_contexts.ok_or(-libc::EINVAL)?;
    let writer = match if by_id && !selector.is_empty() {
        FlatImageWriter::open_by_id(contexts, selector)
    } else {
        FlatImageWriter::open_by_name(contexts, selector)
    } {
        Ok(writer) => writer,
        Err(refusal) if snapshot_fallback(refusal, snapshot.is_some()) => {
            // Snapshot reads never require writable admission of the head.
            return super::open_image_without_writer(
                reader_contexts,
                selector,
                by_id,
                snapshot,
                super::ImageOpenKind::Normal,
            );
        }
        Err(refusal) => return Err(refusal.errno()),
    };
    // A format-1 writer's stable selector is its name, not an ID: the
    // read-only view must open by name so the v1 header is probed.
    let by_id = !matches!(
        writer.head_source(),
        Some(crate::rados_context::HeadSource::Legacy)
    );
    let mut handle = open_read_only_with_pair(reader_contexts, writer.image_id(), by_id, None)?;
    let view = crate::migration_api::native_import_view_for_image(
        handle.contexts(),
        &handle.observed.image_id,
        handle.observed.head.header().features,
        None,
    )?;
    handle.set_native_import_view(view);
    handle.attach_writer(writer);
    handle.initialize_updates(super::ImageOpenKind::Normal)?;
    if let Some(name) = snapshot {
        let status = super::snap_select::select_named(&handle, Some(name));
        if status != 0 {
            return Err(status);
        }
    }
    Ok(handle)
}

/// Open a writable head by name, or select an immutable named snapshot.
///
/// # Safety
/// `io` is a live ioctx from the librados instance of the process, which
/// must stay loaded while the image handle lives; `name` and an optional
/// `snap_name` are NUL-terminated, and `image` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_open(
    io: *mut c_void,
    name: *const c_char,
    image: *mut *mut c_void,
    snap_name: *const c_char,
) -> c_int {
    unsafe { open(io, name, image, snap_name, false) }
}

/// Open a writable head by ID, or select an immutable named snapshot.
///
/// # Safety
/// The same ownership and pointer requirements as `rbd_open` apply.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_open_by_id(
    io: *mut c_void,
    id: *const c_char,
    image: *mut *mut c_void,
    snap_name: *const c_char,
) -> c_int {
    unsafe { open(io, id, image, snap_name, true) }
}

type Progress = Option<unsafe extern "C" fn(u64, u64, *mut c_void) -> c_int>;

/// Install a one-shot callback between the read and write of a partial crypto unit.
#[cfg(feature = "lab-diagnostics")]
#[unsafe(no_mangle)]
pub extern "C" fn rbd_lab_arm_crypto_rmw_hook(
    callback: unsafe extern "C" fn(*mut c_void),
    data: *mut c_void,
) {
    crate::flat_writer::arm_lab_crypto_rmw_hook(callback, data as usize);
}

/// Fail the next image header watch registration during writer recovery.
#[cfg(feature = "lab-diagnostics")]
#[unsafe(no_mangle)]
pub extern "C" fn rbd_lab_fail_next_rewatch_registration() {
    crate::writer_recovery::fail_next_lab_rewatch_registration();
}

/// Install one-shot callbacks for a registered rewatch and close admission.
///
/// # Safety
/// Both callbacks and `data` must remain valid until both callbacks return.
#[cfg(feature = "lab-diagnostics")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_lab_arm_recovery_close_hooks(
    rewatch: unsafe extern "C" fn(*mut c_void),
    close: unsafe extern "C" fn(*mut c_void),
    data: *mut c_void,
) {
    crate::writer_recovery::arm_lab_recovery_close_hooks(
        (rewatch, data as usize),
        (close, data as usize),
    );
}

/// Arm one synthetic watch error after the next writable watch registers.
#[cfg(feature = "lab-diagnostics")]
#[unsafe(no_mangle)]
pub extern "C" fn rbd_lab_arm_open_watch_loss() {
    crate::flat_writer::arm_lab_open_watch_loss();
}

/// Return whether the next-open watch error is still armed.
#[cfg(feature = "lab-diagnostics")]
#[unsafe(no_mangle)]
pub extern "C" fn rbd_lab_open_watch_loss_remaining() -> c_int {
    i32::from(crate::flat_writer::lab_open_watch_loss_remaining())
}

/// Arm one synthetic provider watch error at a precise validation boundary.
/// Available only in diagnostics builds; the next metadata validation consumes it.
///
/// # Safety
/// `image` must be a live writable image handle.
#[cfg(feature = "lab-diagnostics")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_lab_arm_validation_watch_loss(image: *mut c_void, mode: u8) -> c_int {
    if image.is_null() || !matches!(mode, 1 | 2) {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _pin = match handle.activity.reserve() {
        Ok(pin) => pin,
        Err(status) => return status,
    };
    let Some(writer) = handle.writer() else {
        return -libc::EROFS;
    };
    writer
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .arm_lab_validation_loss(mode);
    0
}

/// Return whether the armed validation loss has yet to be delivered.
///
/// # Safety
/// `image` must be a live writable image handle.
#[cfg(feature = "lab-diagnostics")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_lab_validation_watch_loss_remaining(image: *mut c_void) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _pin = match handle.activity.reserve() {
        Ok(pin) => pin,
        Err(status) => return status,
    };
    let Some(writer) = handle.writer() else {
        return -libc::EROFS;
    };
    let mode = writer
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .lab_validation_loss_remaining();
    i32::from(mode)
}

/// Deliver one synthetic watch error to a live writable image.
///
/// # Safety
/// `image` must be a live writable image handle.
#[cfg(feature = "lab-diagnostics")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_lab_inject_watch_loss(image: *mut c_void) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _pin = match handle.activity.reserve() {
        Ok(pin) => pin,
        Err(status) => return status,
    };
    let Some(writer) = handle.writer() else {
        return -libc::EROFS;
    };
    writer
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .inject_lab_watch_loss();
    0
}

/// Number of accepted write submissions not yet admitted to the serial lane.
///
/// # Safety
/// `image` must be a live writable image handle.
#[cfg(feature = "lab-diagnostics")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_lab_pending_write_submissions(image: *mut c_void) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _pin = match handle.activity.reserve() {
        Ok(pin) => pin,
        Err(error) => return error,
    };
    let state = handle.activity.lock();
    match state.next_submission.checked_sub(state.admitted_submission) {
        Some(pending) => c_int::try_from(pending).unwrap_or(c_int::MAX),
        None => -libc::EIO,
    }
}

fn reserve_data_write(
    handle: &ImageHandle,
    offset: u64,
    request: DataRequest,
) -> Result<super::WriteActivityPermit, c_int> {
    // The clip check precedes the read-only/snapshot refusal (spec section 1);
    // a target that refuses writes never reaches the writer's own check.
    if let Some(size) = unwritable_image_size(handle)
        && let Some(status) = clip_refusal(offset, request.length()?, size)
    {
        return Err(status);
    }
    handle.activity.reserve_data_submission()?.admit_data(|| {
        let writer = handle.writer.as_ref().ok_or(-libc::EROFS)?;
        writer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .validate_data_request(offset, request)
    })
}

/// Read one destination raw extent as the migration source sees it: header-area
/// bytes are raw source bytes, DATA bytes are source plaintext (the source
/// handle applies its own loaded format).
fn read_imported_extent(
    source: &crate::migration_api::ImportView,
    reads: &mut crate::migration_api::ImportReadSession<'_>,
    data_offset: u64,
    source_revision: u64,
    raw: u64,
    output: &mut [u8],
) -> Result<(), c_int> {
    match raw.checked_sub(data_offset) {
        Some(data) => reads.read_revision(source_revision, data, output),
        None => source.read_raw_into(raw, output),
    }
}

fn ensure_native_import_range(
    handle: &ImageHandle,
    writer: &mut FlatImageWriter,
    offset: u64,
    length: u64,
) -> Result<(), c_int> {
    let Some(source) = handle.native_import_view.as_deref() else {
        return Ok(());
    };
    let data_offset = writer.cryptor().map_or(0, |crypto| crypto.data_offset());
    let offset = offset.checked_add(data_offset).ok_or(-libc::EOVERFLOW)?;
    let snapshots = source.migration_snapshots()?;
    let destination = writer.migration_destination_geometry()?;
    let mut reads = source.read_session_for_mutation();
    writer.ensure_imported_range(
        &snapshots,
        source.head_size(),
        (destination.0, &destination.1),
        offset,
        length,
        |source_revision, raw, output| {
            read_imported_extent(
                source,
                &mut reads,
                data_offset,
                source_revision,
                raw,
                output,
            )
        },
    )
}

fn ensure_native_import_raw_range_retained(
    handle: &ImageHandle,
    writer: &mut FlatImageWriter,
    plan: &crate::flat_writer::ResizePlan,
    offset: u64,
    length: u64,
) -> Result<(), c_int> {
    let Some(source) = handle.native_import_view.as_deref() else {
        return Ok(());
    };
    let data_offset = writer.cryptor().map_or(0, |crypto| crypto.data_offset());
    let snapshots = source.migration_snapshots()?;
    let destination = writer.migration_destination_geometry()?;
    let mut reads = source.read_session_for_mutation();
    writer.ensure_imported_range_retained(
        crate::flat_writer::ImportedRange {
            snapshots: &snapshots,
            head_size: source.head_size(),
            destination: (destination.0, &destination.1),
            offset,
            length,
        },
        plan,
        |source_revision, raw, output| {
            read_imported_extent(
                source,
                &mut reads,
                data_offset,
                source_revision,
                raw,
                output,
            )
        },
    )
}

/// Confirm imported history before an application mutation, then guard its
/// snap context atomically. A causal LE assertion failure triggers another
/// history reconciliation; unrelated provider `ERANGE` errors propagate.
fn native_import_mutation<T>(
    handle: &ImageHandle,
    writer: &mut FlatImageWriter,
    offset: u64,
    length: u64,
    mut operation: impl FnMut(&mut FlatImageWriter) -> Result<T, c_int>,
) -> Result<T, c_int> {
    if writer.migration_state() == Some(crate::image_api::migration::MIGRATION_STATE_EXECUTED) {
        writer.set_native_import_guard(None, &[])?;
        return operation(writer);
    }
    let Some(source) = handle.native_import_view.as_deref() else {
        return operation(writer);
    };
    // The independent physical-history preflight establishes the imported
    // revisions; the LE snap-context assertion then fences this mutation
    // against concurrent snap-context advancement.
    ensure_native_import_range(handle, writer, offset, length)?;
    let snapshot_ids: Vec<_> = source.destination_snapshot_ids().collect();
    writer.set_native_import_guard(Some(source.final_destination_boundary()), &snapshot_ids)?;
    loop {
        let result = operation(writer);
        let guard_failed = writer.take_native_import_guard_failure();
        if !guard_failed || result.as_ref().is_ok() || result.as_ref().err() != Some(&-libc::ERANGE)
        {
            return result;
        }
        ensure_native_import_range(handle, writer, offset, length)?;
    }
}

/// Validate a repeated-pattern request before creating a borrowed Rust slice.
///
/// Synchronous writesame is limited to `INT_MAX` bytes by the pinned C API.
/// The pattern itself must fit Rust's maximum slice length even when the
/// logical write is shorter.
fn valid_writesame_request(
    pattern: *const c_char,
    pattern_length: usize,
    length: usize,
    max_length: usize,
) -> bool {
    !pattern.is_null()
        && pattern_length != 0
        && pattern_length <= isize::MAX as usize
        && length <= max_length
        && length.is_multiple_of(pattern_length)
}

/// Resize a writable head, permitting shrink as in the pinned C API.
///
/// # Safety
/// `image` is a live image handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_resize(image: *mut c_void, size: u64) -> c_int {
    unsafe { rbd_resize2(image, size, true, None, ptr::null_mut()) }
}

/// Resize a writable head with explicit shrink permission and progress.
///
/// # Safety
/// `image` is live. `cbdata` remains valid during this call when `callback`
/// is supplied; the callback follows the C ABI and must not unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_resize2(
    image: *mut c_void,
    size: u64,
    allow_shrink: bool,
    callback: Progress,
    cbdata: *mut c_void,
) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    if handle.writer.is_none() {
        return -libc::EROFS;
    }
    super::drive_forwardable_admin(
        handle,
        |activity| {
            activity
                .reserve_data_submission()
                .and_then(crate::image_api::WriteSubmission::admit)
        },
        |writer| {
            writer.refresh()?;
            if writer.operations_disabled() {
                return Err(-libc::EROFS);
            }
            Ok(())
        },
        || Ok(()),
        super::AdminForwardSpec {
            operation: Some(&rustyrbd::AdminOperation::Resize { size, allow_shrink }),
            label: "resize",
            admission: super::AdminOp::Resize,
            forward_if_features: 0,
            rebuild: false,
            disabled_journal_policy: false,
            // Resize is the first admin mutation admissible on a format-1 head
            // (WP-5 S5): the writer is resolved through the resize admission.
        },
        |completed, total| {
            if let Some(callback) = callback {
                unsafe { callback(completed, total, cbdata) };
            }
        },
        |writer, permit| {
            let mut callback_failed = false;
            let result = FlatImageWriter::commit_retained_resize(
                writer,
                size,
                allow_shrink,
                None,
                |writer, plan| {
                    if plan.new_raw_size() >= plan.old_raw_size()
                        || writer.migration_state()
                            == Some(crate::image_api::migration::MIGRATION_STATE_EXECUTED)
                    {
                        return Ok(());
                    }
                    let Some(source) = handle.native_import_view.as_deref() else {
                        return Ok(());
                    };
                    let snapshots = source.migration_snapshots()?;
                    let destination = writer.migration_destination_geometry()?;
                    let overlap = FlatImageWriter::migration_effective_overlap(
                        &snapshots,
                        source.head_size(),
                        (destination.0, &destination.1),
                    )?;
                    let copy_end = plan.old_raw_size().min(overlap);
                    let copy_length = copy_end.saturating_sub(plan.new_raw_size());
                    if copy_length == 0 {
                        return Ok(());
                    }
                    ensure_native_import_raw_range_retained(
                        handle,
                        writer,
                        plan,
                        plan.new_raw_size(),
                        copy_length,
                    )
                },
                |completed, total| {
                    permit.progress(|| {
                        let status =
                            callback.map_or(0, |cb| unsafe { cb(completed, total, cbdata) });
                        callback_failed = status < 0;
                        status
                    })
                },
            );
            match result {
                Ok(committed) => super::AdminLocal::Settled(
                    committed.finish(|| handle.notify_accepted_data_update()),
                ),
                Err(status) if status == -crate::ERESTART && !callback_failed => {
                    super::AdminLocal::Restart
                }
                Err(status) => super::AdminLocal::Settled(status),
            }
        },
    )
}

/// Resize a writable head with progress and the reference's implicit shrink
/// permission.
///
/// # Safety
/// The requirements of `rbd_resize2` apply.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_resize_with_progress(
    image: *mut c_void,
    size: u64,
    callback: Progress,
    cbdata: *mut c_void,
) -> c_int {
    unsafe { rbd_resize2(image, size, true, callback, cbdata) }
}

/// Wait state of a synchronous write that runs through the AIO path.
#[cfg(feature = "experimental-aio")]
struct SyncWriteWait {
    done: Mutex<bool>,
    changed: Condvar,
}

#[cfg(feature = "experimental-aio")]
unsafe extern "C" fn sync_write_done(_completion: *mut c_void, arg: *mut c_void) {
    let wait = unsafe { &*arg.cast::<SyncWriteWait>() };
    *wait
        .done
        .lock()
        .unwrap_or_else(|poison| poison.into_inner()) = true;
    wait.changed.notify_all();
}

/// Clip a synchronous write to the logical image size before submission, as
/// the reference does: an offset at or past the end is `-EINVAL`, a range
/// crossing the end shrinks to the bytes inside the image. A handle without a
/// writer passes the length through so the AIO path reports its refusal.
#[cfg(feature = "experimental-aio")]
fn clip_sync_write(handle: &ImageHandle, offset: u64, length: usize) -> Result<usize, c_int> {
    let Some(writer) = &handle.writer else {
        return Ok(length);
    };
    if length == 0 {
        return Ok(0);
    }
    let size = writer
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .logical_size()?;
    let remaining = size.checked_sub(offset).filter(|left| *left > 0);
    let remaining = remaining.ok_or(-libc::EINVAL)?;
    Ok(usize::try_from(remaining).map_or(length, |left| length.min(left)))
}

/// Submit a synchronous write through the AIO path — same admission,
/// pipelining, ordering and completion rules — and wait for its result.
/// The AIO completion reports 0 on success; the synchronous contract returns
/// the written byte count, which is the already clipped `length`.
///
/// # Safety
/// As `submit_aio_write`: the source fragments stay valid and immutable until
/// this call returns.
#[cfg(feature = "experimental-aio")]
unsafe fn write_via_aio(
    image: *mut c_void,
    offset: u64,
    source: AioWriteSource,
    length: usize,
) -> isize {
    let wait = SyncWriteWait {
        done: Mutex::new(false),
        changed: Condvar::new(),
    };
    let mut completion = ptr::null_mut();
    let created = unsafe {
        crate::rbd_aio_create_completion(
            std::ptr::from_ref(&wait).cast_mut().cast(),
            Some(sync_write_done),
            &mut completion,
        )
    };
    if created != 0 {
        return created as isize;
    }
    let submitted = unsafe { submit_aio_write(image, offset, source, completion) };
    let status = if submitted != 0 {
        submitted as isize
    } else {
        let mut done = wait
            .done
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        while !*done {
            done = wait
                .changed
                .wait(done)
                .unwrap_or_else(|poison| poison.into_inner());
        }
        drop(done);
        unsafe { crate::rbd_aio_get_return_value(completion) }
    };
    unsafe { crate::rbd_aio_release(completion) };
    if status == 0 { length as isize } else { status }
}

/// Write a clipped head range and return its durable byte count.
///
/// # Safety
/// `image` is a live image handle. For positive `length`, `buffer` is valid
/// for that many immutable bytes until the call returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_write(
    image: *mut c_void,
    offset: u64,
    length: usize,
    buffer: *const c_char,
) -> isize {
    unsafe { write_flagged(image, offset, length, buffer, false) }
}

/// [`rbd_write`] with the client cache's FUA decision.
///
/// # Safety
/// As `rbd_write`.
#[cfg_attr(not(feature = "experimental-aio"), expect(unused_variables))]
unsafe fn write_flagged(
    image: *mut c_void,
    offset: u64,
    length: usize,
    buffer: *const c_char,
    fua: bool,
) -> isize {
    if image.is_null() || length > isize::MAX as usize || (length != 0 && buffer.is_null()) {
        return -libc::EINVAL as isize;
    }
    #[cfg(feature = "experimental-aio")]
    {
        unsafe {
            write_source(
                image,
                offset,
                AioWriteSource::Contiguous {
                    base: buffer as usize,
                    length,
                    fua,
                },
            )
        }
    }
    #[cfg(not(feature = "experimental-aio"))]
    {
        let handle = unsafe { &*image.cast::<ImageHandle>() };
        let data = if length == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(buffer.cast::<u8>(), length) }
        };
        write_serial(handle, offset, length, |writer| writer.write(offset, data))
    }
}

/// Serial synchronous write: admitted, ordered and executed on the caller's
/// thread with the writer held; native-import images route through the
/// importer.
fn write_serial(
    handle: &ImageHandle,
    offset: u64,
    length: usize,
    operation: impl FnMut(&mut FlatImageWriter) -> Result<usize, c_int>,
) -> isize {
    let permit = match reserve_data_write(handle, offset, DataRequest::Write(length)) {
        Ok(permit) => permit,
        Err(status) => return status as isize,
    };
    permit.wait_turn();
    let Some(writer) = &handle.writer else {
        return -libc::EROFS as isize;
    };
    let mut writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
    native_import_mutation(handle, &mut writer, offset, length as u64, operation)
        .map_or_else(|status| status as isize, |written| written as isize)
}

/// Synchronous write of a plain data source (contiguous or vectored) and its
/// durable byte count. Steady-state writes take the same admission and
/// pipelined submission as `rbd_aio_write` and wait for the result (adr
/// 0532). Native-import images keep the serial path: they mutate a foreign
/// head through the importer.
///
/// # Safety
/// `image` is a live image handle; the fragments of `source` stay valid and
/// immutable until this call returns.
#[cfg(feature = "experimental-aio")]
unsafe fn write_source(image: *mut c_void, offset: u64, source: AioWriteSource) -> isize {
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let total = match source.length() {
        Ok(total) => total as usize,
        Err(status) => return status as isize,
    };
    if handle.native_import_view.is_none() {
        return match clip_sync_write(handle, offset, total) {
            Ok(accepted) => unsafe {
                let source = if accepted == total {
                    source
                } else {
                    source.clipped(accepted)
                };
                write_via_aio(image, offset, source, accepted)
            },
            Err(status) => status as isize,
        };
    }
    write_serial(handle, offset, total, |writer| unsafe {
        source.write(writer, offset)
    })
}

/// Synchronous vectored write with the RADOS operation flags (the C
/// `rbd_writev` has no flags; doc/spec/rustyrbd/cxx-abi.md section 11). An
/// empty descriptor list is a zero-length write.
///
/// # Safety
/// `image` is a live image handle. `iov` describes valid immutable bytes that
/// stay valid until this call returns; every positive-length base is
/// non-null.
#[cfg(feature = "librbd-cxx")]
pub(crate) unsafe fn write_vectored(
    image: *mut c_void,
    offset: u64,
    iov: &[Iovec],
    op_flags: c_int,
) -> isize {
    if image.is_null() {
        return -libc::EINVAL as isize;
    }
    match collect_spans(iov) {
        Ok((spans, _)) => unsafe {
            write_source(
                image,
                offset,
                AioWriteSource::Vector {
                    spans,
                    fua: op_flags & OP_FLAG_FADVISE_FUA != 0,
                },
            )
        },
        Err(status) => status as isize,
    }
}

/// Write with RADOS operation flags. FUA (`0x80`) is write-through: the call
/// returns after the OSD commit even when the client cache is active.
///
/// # Safety
/// The pointer and lifetime requirements are those of `rbd_write`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_write2(
    image: *mut c_void,
    offset: u64,
    length: usize,
    buffer: *const c_char,
    op_flags: c_int,
) -> isize {
    unsafe {
        write_flagged(
            image,
            offset,
            length,
            buffer,
            op_flags & OP_FLAG_FADVISE_FUA != 0,
        )
    }
}

/// Discard whole objects in a clipped range. Partial object spans retain
/// their prior data while reporting their accepted byte count.
///
/// # Safety
/// `image` is a live image handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_discard(image: *mut c_void, offset: u64, length: u64) -> c_int {
    if image.is_null() || length > c_int::MAX as u64 {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let permit = match reserve_data_write(handle, offset, DataRequest::Sparse { length }) {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    permit.wait_turn();
    let Some(writer) = &handle.writer else {
        return -libc::EROFS;
    };
    let mut writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
    native_import_mutation(handle, &mut writer, offset, length, |writer| {
        writer.sparse(offset, length, None)
    })
    .map_or_else(|status| status, |accepted| accepted as c_int)
}

/// Write a clipped zero range without an image-sized zero buffer.
/// `zero_flags=1` requests fully provisioned data objects.
///
/// # Safety
/// `image` is a live image handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_write_zeroes(
    image: *mut c_void,
    offset: u64,
    length: usize,
    zero_flags: c_int,
    _op_flags: c_int,
) -> isize {
    if image.is_null() || length > isize::MAX as usize || zero_flags & !1 != 0 {
        return -libc::EINVAL as isize;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let permit = match reserve_data_write(
        handle,
        offset,
        DataRequest::Sparse {
            length: length as u64,
        },
    ) {
        Ok(permit) => permit,
        Err(status) => return status as isize,
    };
    permit.wait_turn();
    let Some(writer) = &handle.writer else {
        return -libc::EROFS as isize;
    };
    let mut writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
    native_import_mutation(handle, &mut writer, offset, length as u64, |writer| {
        writer.sparse(offset, length as u64, Some(zero_flags == 1))
    })
    .map_or_else(|status| status as isize, |accepted| accepted as isize)
}

/// Repeat a compact input pattern across a clipped image range.
///
/// # Safety
/// `image` is live and `pattern` is readable for `pattern_length` bytes
/// until this call returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_writesame(
    image: *mut c_void,
    offset: u64,
    length: usize,
    pattern: *const c_char,
    pattern_length: usize,
    _op_flags: c_int,
) -> isize {
    if image.is_null()
        || !valid_writesame_request(pattern, pattern_length, length, i32::MAX as usize)
    {
        return -libc::EINVAL as isize;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let permit = match reserve_data_write(
        handle,
        offset,
        DataRequest::Pattern {
            length,
            pattern: pattern_length,
        },
    ) {
        Ok(permit) => permit,
        Err(status) => return status as isize,
    };
    permit.wait_turn();
    let Some(writer) = &handle.writer else {
        return -libc::EROFS as isize;
    };
    let mut writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
    let pattern = unsafe { std::slice::from_raw_parts(pattern.cast::<u8>(), pattern_length) };
    native_import_mutation(handle, &mut writer, offset, length as u64, |writer| {
        writer.writesame(offset, length, pattern)
    })
    .map_or_else(|status| status as isize, |accepted| accepted as isize)
}

/// Compare and durably replace one object-local image range atomically.
/// The mismatch pointer receives the image-absolute offset of the first
/// differing byte (doc/spec/rustyrbd/cxx-abi.md Note S7 CAW).
///
/// # Safety
/// `image` is live; for positive `length`, both buffers are readable for
/// that length. A non-null `mismatch_off` is writable through this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_compare_and_write(
    image: *mut c_void,
    offset: u64,
    length: usize,
    comparison: *const c_char,
    replacement: *const c_char,
    mismatch_off: *mut u64,
    _op_flags: c_int,
) -> isize {
    if image.is_null()
        || length > isize::MAX as usize
        || (length != 0 && (comparison.is_null() || replacement.is_null()))
    {
        return -libc::EINVAL as isize;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let expected = if length == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(comparison.cast::<u8>(), length) }
    };
    let replacement = if length == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(replacement.cast::<u8>(), length) }
    };
    compare_and_write_serial(
        handle,
        offset,
        DataRequest::Compare {
            expected: length,
            replacement: length,
        },
        mismatch_off,
        |writer| writer.compare_and_write(offset, expected, replacement),
    )
}

/// Serial synchronous compare-and-write: the writer is held for the whole
/// operation. A mismatch stores the image-absolute offset of the first
/// differing byte through a non-null `mismatch_off`
/// (doc/spec/rustyrbd/cxx-abi.md Note S7 CAW).
fn compare_and_write_serial(
    handle: &ImageHandle,
    offset: u64,
    request: DataRequest,
    mismatch_off: *mut u64,
    mut operation: impl FnMut(&mut FlatImageWriter) -> Result<usize, (c_int, Option<u64>)>,
) -> isize {
    let length = match request {
        DataRequest::Compare { expected, .. } => expected as u64,
        _ => unreachable!("compare-and-write admits Compare requests only"),
    };
    let permit = match reserve_data_write(handle, offset, request) {
        Ok(permit) => permit,
        Err(status) => return status as isize,
    };
    permit.wait_turn();
    let Some(writer) = &handle.writer else {
        return -libc::EROFS as isize;
    };
    let mut writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
    let mut mismatch = None;
    let result = native_import_mutation(handle, &mut writer, offset, length, |writer| {
        operation(writer).map_err(|(status, location)| {
            mismatch = location;
            status
        })
    });
    match result {
        Ok(written) => written as isize,
        Err(status) => {
            if let Some(location) = mismatch
                && !mismatch_off.is_null()
            {
                unsafe { mismatch_off.write(location) };
            }
            status as isize
        }
    }
}

/// Synchronous vectored compare-and-write of equal-length fragment lists
/// (doc/spec/rustyrbd/cxx-abi.md section 11); serial like the contiguous
/// form.
///
/// # Safety
/// `image` is live; the fragments of `comparison` and `replacement` describe
/// valid immutable bytes that stay valid until this call returns. A non-null
/// `mismatch_off` is writable through the call.
#[cfg(feature = "librbd-cxx")]
pub(crate) unsafe fn compare_and_write_vectored(
    image: *mut c_void,
    offset: u64,
    comparison: &[Iovec],
    replacement: &[Iovec],
    mismatch_off: *mut u64,
    _op_flags: c_int,
) -> isize {
    if image.is_null() {
        return -libc::EINVAL as isize;
    }
    let (expected, expected_length) = match collect_spans(comparison) {
        Ok(value) => value,
        Err(status) => return status as isize,
    };
    let (replacement, replacement_length) = match collect_spans(replacement) {
        Ok(value) => value,
        Err(status) => return status as isize,
    };
    if expected_length != replacement_length {
        return -libc::EINVAL as isize;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    compare_and_write_serial(
        handle,
        offset,
        DataRequest::Compare {
            expected: expected_length,
            replacement: replacement_length,
        },
        mismatch_off,
        |writer| {
            let expected = unsafe { span_slices(&expected) }.map_err(|status| (status, None))?;
            let replacement =
                unsafe { span_slices(&replacement) }.map_err(|status| (status, None))?;
            writer.compare_and_write_vectored(offset, &expected, &replacement)
        },
    )
}

fn head_flush_writer(handle: &ImageHandle) -> Option<Arc<Mutex<FlatImageWriter>>> {
    if handle.selected_snapshot.is_some() || handle.selected_view().is_some() {
        None
    } else {
        handle.writer.clone()
    }
}

/// Fence image writes accepted before this call and apply the writable HEAD's
/// managed DATA policy. An unowned Standard/Transient HEAD returns EROFS until
/// explicit acquisition; immutable/read-only views only drain their prefix.
///
/// # Safety
/// `image` is a live image handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_flush(image: *mut c_void) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let (_permit, fence) = match handle.activity.reserve_flush() {
        Ok(reservation) => reservation,
        Err(status) => return status,
    };
    let writer = head_flush_writer(handle);
    // The feature bit is already loaded on the handle; no writer lock is
    // taken on the unjournaled flush path.
    let journaling = handle.observed.head.header().features & FEATURE_JOURNALING != 0;
    if writer.is_some() {
        if let Err(status) = handle.activity.wait_user_flush(fence) {
            return status;
        }
    } else {
        handle.activity.wait_submission_fence(fence);
    }
    // The user flush also journals its empty Flush event after the existing
    // fence (journaling S7, spec hook 6); internal flushes never call it.
    if journaling && let Some(writer) = &writer {
        let status = writer
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .flush_journal();
        if status != 0 {
            return status;
        }
    }
    // Admission is the ownership linearization point. Reacquiring again
    // after a subsequent peer release could turn a completed flush into a
    // new, unrelated contended operation.
    0
}

/// Submit a flush that fences every image write accepted before this call.
/// The completion fires after the entire accepted prefix has settled and the
/// writable HEAD's managed DATA policy has admitted the USER flush.
///
/// # Safety
/// `image` is a live image handle and `completion` is a live, unsubmitted
/// completion from this library. Both retain their normal release obligations.
#[cfg(feature = "experimental-aio")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_flush(image: *mut c_void, completion: *mut c_void) -> c_int {
    let ticket = match unsafe { Ticket::claim(completion) } {
        Ok(ticket) => ticket,
        Err(status) => return status,
    };
    if image.is_null() {
        return ticket.fail(-libc::EINVAL, None);
    }
    if let Err(status) = crate::serial_worker::ensure() {
        return ticket.fail(status, None);
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    ticket.bind_image_events(handle);
    if let Err(status) = ticket.bind_image_strand(image, &handle.strand) {
        return ticket.fail(status, None);
    }
    let (mut permit, fence) = match handle.activity.reserve_flush() {
        Ok(reservation) => reservation,
        Err(status) => return ticket.fail(status, None),
    };
    let callback_pin = match CallbackPin::reserve(&handle.activity) {
        Ok(pin) => pin,
        Err(status) => {
            permit.release();
            return ticket.fail(status, None);
        }
    };
    let activity = Arc::clone(&handle.activity);
    let writer = head_flush_writer(handle);
    let journaling = handle.observed.head.header().features & FEATURE_JOURNALING != 0;
    let retained = Arc::clone(&ticket.completion);
    let worker_pin = callback_pin.clone();
    let ready_activity = Arc::clone(&activity);
    crate::serial_worker::submit_when(
        Arc::as_ptr(&activity) as usize,
        fence,
        crate::serial_worker::Phase::Flush,
        Box::new(move || ready_activity.submission_fence_settled(fence)),
        Box::new(move || {
            let fence_result = if writer.is_some() {
                activity.wait_user_flush(fence)
            } else {
                activity.wait_submission_fence(fence);
                Ok(())
            };
            let status = match fence_result {
                Ok(()) if journaling => writer.as_ref().map_or(0, |writer| {
                    writer
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner())
                        .flush_journal()
                }),
                Ok(()) => 0,
                Err(status) => status,
            };
            // Private writer ownership retires before releasing the operation
            // pin: a callback can close and consume the image immediately.
            drop(writer);
            // The fence is the operation; the callback is not. Release the
            // operation before user code runs, so a callback that closes the
            // image does not wait for its own fence.
            permit.release();
            retained.finish(status as isize, Some(worker_pin));
        }),
    );
    ticket.commit();
    0
}

/// Submit one watched image write and complete after its durable RADOS result.
///
/// # Safety
/// `image` is a live image handle. The caller keeps `buffer` immutable for
/// `length` bytes until completion. `completion` is live and unsubmitted.
#[cfg(feature = "experimental-aio")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_write(
    image: *mut c_void,
    offset: u64,
    length: usize,
    buffer: *const c_char,
    completion: *mut c_void,
) -> c_int {
    unsafe { aio_write_flagged(image, offset, length, buffer, completion, false) }
}

/// `LIBRADOS_OP_FLAG_FADVISE_FUA`: the write is write-through.
const OP_FLAG_FADVISE_FUA: c_int = 0x80;
/// `RBD_FEATURE_JOURNALING`: the user flush also journals a Flush event.
const FEATURE_JOURNALING: u64 = 1 << 6;

/// [`rbd_aio_write`] with the client cache's FUA decision.
///
/// # Safety
/// As `rbd_aio_write`.
#[cfg(feature = "experimental-aio")]
unsafe fn aio_write_flagged(
    image: *mut c_void,
    offset: u64,
    length: usize,
    buffer: *const c_char,
    completion: *mut c_void,
    fua: bool,
) -> c_int {
    if image.is_null() || length > isize::MAX as usize || (length != 0 && buffer.is_null()) {
        return -libc::EINVAL;
    }
    unsafe {
        submit_aio_write(
            image,
            offset,
            AioWriteSource::Contiguous {
                base: buffer as usize,
                length,
                fua,
            },
            completion,
        )
    }
}

/// Submit an image write with RADOS operation flags.
///
/// # Safety
/// The buffer and completion lifetime requirements are those of `rbd_aio_write`.
#[cfg(feature = "experimental-aio")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_write2(
    image: *mut c_void,
    offset: u64,
    length: usize,
    buffer: *const c_char,
    completion: *mut c_void,
    op_flags: c_int,
) -> c_int {
    unsafe {
        aio_write_flagged(
            image,
            offset,
            length,
            buffer,
            completion,
            op_flags & OP_FLAG_FADVISE_FUA != 0,
        )
    }
}

/// Submit a contiguous asynchronous write carrying a caller-supplied CRC32C.
///
/// The pinned reference stores the hint so its transport skips recomputing the
/// write CRC. This adapter's write path computes no CRC, so the hint and the
/// operation flags are not used: the write is identical to `rbd_aio_write2`.
///
/// # Safety
/// The buffer and completion lifetime requirements are those of `rbd_aio_write`.
#[cfg(feature = "experimental-aio")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_write_with_crc32c(
    image: *mut c_void,
    offset: u64,
    length: usize,
    buffer: *const c_char,
    _precomputed_crc32c: u32,
    completion: *mut c_void,
    _op_flags: c_int,
) -> c_int {
    unsafe { rbd_aio_write2(image, offset, length, buffer, completion, _op_flags) }
}

/// Submit one watched sparse discard and complete after its durable object
/// removals. A successful completion reports zero.
///
/// # Safety
/// `image` is a live handle and `completion` is live and unsubmitted.
#[cfg(feature = "experimental-aio")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_discard(
    image: *mut c_void,
    offset: u64,
    length: u64,
    completion: *mut c_void,
) -> c_int {
    unsafe {
        submit_aio_write(
            image,
            offset,
            AioWriteSource::Sparse {
                length,
                thick: None,
            },
            completion,
        )
    }
}

/// Submit sparse or fully provisioned zeroes under the watched image head.
/// A successful completion reports zero.
///
/// # Safety
/// `image` is a live handle and `completion` is live and unsubmitted.
#[cfg(feature = "experimental-aio")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_write_zeroes(
    image: *mut c_void,
    offset: u64,
    length: usize,
    completion: *mut c_void,
    zero_flags: c_int,
    _op_flags: c_int,
) -> c_int {
    // Unknown flag bits are a completion error, not a submission error: the
    // pinned reference validates them after the entry point (spec 3.5). The
    // length has no limit there, and the request is clipped like any write.
    if zero_flags & !1 != 0 {
        let ticket = match unsafe { Ticket::claim(completion) } {
            Ok(ticket) => ticket,
            Err(status) => return status,
        };
        return ticket.fail(-libc::EINVAL, None);
    }
    unsafe {
        submit_aio_write(
            image,
            offset,
            AioWriteSource::Sparse {
                length: length as u64,
                thick: Some(zero_flags == 1),
            },
            completion,
        )
    }
}

/// Submit a repeated-pattern write, completing with zero after durable
/// image-object writes.
///
/// # Safety
/// The caller keeps `pattern` readable until completion. `image` and
/// `completion` obey the `rbd_aio_write` lifetime requirements.
#[cfg(feature = "experimental-aio")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_writesame(
    image: *mut c_void,
    offset: u64,
    length: usize,
    pattern: *const c_char,
    pattern_length: usize,
    completion: *mut c_void,
    _op_flags: c_int,
) -> c_int {
    if !valid_writesame_request(pattern, pattern_length, length, isize::MAX as usize) {
        return -libc::EINVAL;
    }
    unsafe {
        submit_aio_write(
            image,
            offset,
            AioWriteSource::Pattern {
                base: pattern as usize,
                pattern_length,
                length,
            },
            completion,
        )
    }
}

/// Submit one atomic compare-and-write. A successful completion reports
/// zero; a mismatch publishes its image-absolute offset before completion
/// reports EILSEQ (doc/spec/rustyrbd/cxx-abi.md Note S7 CAW).
///
/// # Safety
/// The caller keeps both input buffers and a non-null mismatch destination
/// live until completion. `image` and `completion` follow `rbd_aio_write`.
#[cfg(feature = "experimental-aio")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_compare_and_write(
    image: *mut c_void,
    offset: u64,
    length: usize,
    comparison: *const c_char,
    replacement: *const c_char,
    completion: *mut c_void,
    mismatch_off: *mut u64,
    _op_flags: c_int,
) -> isize {
    if length > isize::MAX as usize
        || (length != 0 && (comparison.is_null() || replacement.is_null()))
    {
        return -libc::EINVAL as isize;
    }
    unsafe {
        submit_aio_write(
            image,
            offset,
            AioWriteSource::Compare {
                expected: comparison as usize,
                replacement: replacement as usize,
                length,
                mismatch: mismatch_off as usize,
            },
            completion,
        ) as isize
    }
}

/// Submit vectored atomic compare-and-write. Descriptor arrays are copied at
/// admission; the caller keeps their positive-length buffers readable until
/// completion and the mismatch destination writable through completion.
///
/// # Safety
/// The pointer, buffer and completion requirements are those of
/// `rbd_aio_writev` and `rbd_aio_compare_and_write`.
#[cfg(feature = "experimental-aio")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_compare_and_writev(
    image: *mut c_void,
    offset: u64,
    comparison: *const Iovec,
    comparison_count: c_int,
    replacement: *const Iovec,
    replacement_count: c_int,
    completion: *mut c_void,
    mismatch_off: *mut u64,
    _op_flags: c_int,
) -> isize {
    let (expected, expected_length) =
        match unsafe { collect_input_spans(comparison, comparison_count) } {
            Ok(spans) => spans,
            Err(status) => return status as isize,
        };
    let (replacement, replacement_length) =
        match unsafe { collect_input_spans(replacement, replacement_count) } {
            Ok(spans) => spans,
            Err(status) => return status as isize,
        };
    if expected_length != replacement_length {
        return -libc::EINVAL as isize;
    }
    unsafe {
        submit_aio_write(
            image,
            offset,
            AioWriteSource::CompareVector {
                expected,
                replacement,
                mismatch: mismatch_off as usize,
            },
            completion,
        ) as isize
    }
}

#[cfg(feature = "experimental-aio")]
struct InputSpan {
    base: usize,
    length: usize,
}

#[cfg(feature = "experimental-aio")]
enum AioWriteSource {
    Contiguous {
        base: usize,
        length: usize,
        /// FUA write: write-through, never acknowledged before its commit.
        fua: bool,
    },
    Vector {
        spans: Box<[InputSpan]>,
        /// FUA write, as `Contiguous::fua`.
        fua: bool,
    },
    Sparse {
        length: u64,
        thick: Option<bool>,
    },
    Pattern {
        base: usize,
        pattern_length: usize,
        length: usize,
    },
    Compare {
        expected: usize,
        replacement: usize,
        length: usize,
        mismatch: usize,
    },
    CompareVector {
        expected: Box<[InputSpan]>,
        replacement: Box<[InputSpan]>,
        mismatch: usize,
    },
}

#[cfg(feature = "experimental-aio")]
impl AioWriteSource {
    fn request(&self) -> Result<DataRequest, c_int> {
        let total = |spans: &[InputSpan]| {
            spans.iter().try_fold(0usize, |sum, span| {
                sum.checked_add(span.length).ok_or(-libc::EOVERFLOW)
            })
        };
        Ok(match self {
            Self::Contiguous { length, .. } => DataRequest::Write(*length),
            Self::Vector { spans, .. } => DataRequest::Write(total(spans)?),
            Self::Sparse { length, .. } => DataRequest::Sparse { length: *length },
            Self::Pattern {
                length,
                pattern_length,
                ..
            } => DataRequest::Pattern {
                length: *length,
                pattern: *pattern_length,
            },
            Self::Compare { length, .. } => DataRequest::Compare {
                expected: *length,
                replacement: *length,
            },
            Self::CompareVector {
                expected,
                replacement,
                ..
            } => DataRequest::Compare {
                expected: total(expected)?,
                replacement: total(replacement)?,
            },
        })
    }

    /// Image extent and FUA flag the client cache admits: plain writes only.
    /// Every other source takes the serial path and completes on commit.
    fn cache_extent(&self, offset: u64) -> Option<(u64, u64, bool)> {
        match self {
            Self::Contiguous { length, fua, .. } => Some((offset, *length as u64, *fua)),
            Self::Vector { spans, fua } => {
                let total = spans
                    .iter()
                    .try_fold(0u64, |sum, span| sum.checked_add(span.length as u64))?;
                Some((offset, total, *fua))
            }
            _ => None,
        }
    }

    /// The source truncated to its first `bytes` bytes (a write crossing the
    /// image end); only plain data sources are clipped.
    fn clipped(self, bytes: usize) -> Self {
        match self {
            Self::Contiguous { base, length, fua } => Self::Contiguous {
                base,
                length: length.min(bytes),
                fua,
            },
            Self::Vector { spans, fua } => {
                let mut left = bytes;
                let spans: Vec<InputSpan> = spans
                    .into_vec()
                    .into_iter()
                    .map_while(|span| {
                        let take = span.length.min(left);
                        left -= take;
                        (take != 0).then_some(InputSpan {
                            base: span.base,
                            length: take,
                        })
                    })
                    .collect();
                Self::Vector {
                    spans: spans.into(),
                    fua,
                }
            }
            other => other,
        }
    }

    fn length(&self) -> Result<u64, c_int> {
        Ok(match self.request()? {
            DataRequest::Write(length) | DataRequest::Pattern { length, .. } => length as u64,
            DataRequest::Sparse { length, .. } => length,
            DataRequest::Compare {
                expected,
                replacement,
            } if expected == replacement => expected as u64,
            DataRequest::Compare { .. } => return Err(-libc::EINVAL),
        })
    }
    /// Plain data fragments of a write the pipelined path can carry
    /// (contiguous or vectored payload); None for every other source.
    ///
    /// # Safety
    /// As [`Self::write`]: the C caller keeps every positive-length source
    /// immutable through completion.
    unsafe fn with_fragments<R>(&self, submit: impl FnOnce(&[&[u8]]) -> R) -> Option<R> {
        match self {
            Self::Contiguous { base, length, .. } if *length != 0 => Some(submit(&[unsafe {
                std::slice::from_raw_parts(*base as *const u8, *length)
            }])),
            Self::Vector { spans, .. } if !spans.is_empty() => {
                let mut fragments = Vec::new();
                fragments.try_reserve_exact(spans.len()).ok()?;
                for span in spans.iter() {
                    fragments.push(unsafe {
                        std::slice::from_raw_parts(span.base as *const u8, span.length)
                    });
                }
                Some(submit(&fragments))
            }
            _ => None,
        }
    }

    // SAFETY: the C caller keeps every positive-length source immutable
    // through completion. The worker alone creates these borrowed slices.
    unsafe fn write(&self, writer: &mut FlatImageWriter, offset: u64) -> Result<usize, c_int> {
        match self {
            Self::Contiguous { base, length, .. } => {
                let data = if *length == 0 {
                    &[][..]
                } else {
                    unsafe { std::slice::from_raw_parts(*base as *const u8, *length) }
                };
                writer.write(offset, data)
            }
            Self::Vector { spans, .. } => {
                writer.write_vectored(offset, &unsafe { span_slices(spans) }?)
            }
            Self::Sparse { length, thick } => writer.sparse(offset, *length, *thick).map(|_| 0),
            Self::Pattern {
                base,
                pattern_length,
                length,
            } => {
                let pattern =
                    unsafe { std::slice::from_raw_parts(*base as *const u8, *pattern_length) };
                writer.writesame(offset, *length, pattern)
            }
            Self::Compare {
                expected,
                replacement,
                length,
                mismatch,
            } => {
                let expected = if *length == 0 {
                    &[][..]
                } else {
                    unsafe { std::slice::from_raw_parts(*expected as *const u8, *length) }
                };
                let replacement = if *length == 0 {
                    &[][..]
                } else {
                    unsafe { std::slice::from_raw_parts(*replacement as *const u8, *length) }
                };
                writer
                    .compare_and_write(offset, expected, replacement)
                    .map_err(|(status, location)| {
                        // `mismatch` is the borrowed pointer value: a null
                        // destination means the caller wants no offset.
                        if let Some(location) = location
                            && *mismatch != 0
                        {
                            unsafe { (*mismatch as *mut u64).write(location) };
                        }
                        status
                    })
            }
            Self::CompareVector {
                expected,
                replacement,
                mismatch,
            } => {
                let comparisons = unsafe { span_slices(expected) }?;
                let replacements = unsafe { span_slices(replacement) }?;
                writer
                    .compare_and_write_vectored(offset, &comparisons, &replacements)
                    .map_err(|(status, location)| {
                        // See the scalar compare-and-write path: `mismatch` is
                        // the borrowed pointer value.
                        if let Some(location) = location
                            && *mismatch != 0
                        {
                            unsafe { (*mismatch as *mut u64).write(location) };
                        }
                        status
                    })
            }
        }
    }
}

/// Every fragment as a borrowed slice.
///
/// # Safety
/// The fragments are valid immutable bytes while the slices live.
#[cfg(feature = "experimental-aio")]
unsafe fn span_slices(spans: &[InputSpan]) -> Result<Vec<&[u8]>, c_int> {
    let mut fragments = Vec::new();
    fragments
        .try_reserve_exact(spans.len())
        .map_err(|_| -libc::ENOMEM)?;
    for span in spans {
        fragments.push(unsafe { std::slice::from_raw_parts(span.base as *const u8, span.length) });
    }
    Ok(fragments)
}

#[cfg(feature = "experimental-aio")]
unsafe fn collect_input_spans(
    iov: *const Iovec,
    iovcnt: c_int,
) -> Result<(Box<[InputSpan]>, usize), c_int> {
    if iovcnt <= 0 || iov.is_null() {
        return Err(-libc::EINVAL);
    }
    collect_spans(unsafe { std::slice::from_raw_parts(iov, iovcnt as usize) })
}

/// Collect the positive-length fragments of `descriptors`, bounded by
/// `isize::MAX` in aggregate (the slice bound of the C API).
#[cfg(feature = "experimental-aio")]
fn collect_spans(descriptors: &[Iovec]) -> Result<(Box<[InputSpan]>, usize), c_int> {
    let mut spans = Vec::new();
    spans
        .try_reserve_exact(descriptors.len())
        .map_err(|_| -libc::ENOMEM)?;
    let mut total = 0usize;
    for entry in descriptors {
        if entry.iov_len != 0 && entry.iov_base.is_null() {
            return Err(-libc::EINVAL);
        }
        total = match total.checked_add(entry.iov_len) {
            Some(total) if total <= isize::MAX as usize => total,
            _ => return Err(-libc::EINVAL),
        };
        if entry.iov_len != 0 {
            spans.push(InputSpan {
                base: entry.iov_base as usize,
                length: entry.iov_len,
            });
        }
    }
    Ok((spans.into(), total))
}

/// Submit a vectored write after copying only its small descriptor array.
/// The caller keeps all positive-length buffers immutable through completion.
///
/// # Safety
/// `iov` points to `iovcnt` readable descriptors; every positive-length base
/// is valid until completion. Image and completion obey `rbd_aio_write`.
#[cfg(feature = "experimental-aio")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_writev(
    image: *mut c_void,
    iov: *const Iovec,
    iovcnt: c_int,
    offset: u64,
    completion: *mut c_void,
) -> c_int {
    let (spans, _) = match unsafe { collect_input_spans(iov, iovcnt) } {
        Ok(spans) => spans,
        Err(status) => return status,
    };
    unsafe {
        submit_aio_write(
            image,
            offset,
            AioWriteSource::Vector { spans, fua: false },
            completion,
        )
    }
}

/// Vectored asynchronous write with RADOS operation flags
/// (doc/spec/rustyrbd/cxx-abi.md section 11 `aio_write_vectored`: the C
/// `rbd_aio_writev` has no flags). The caller keeps every positive-length
/// source immutable until completion (the C++ layer retains the bufferlist
/// references separately, in the completion finisher).
///
/// # Safety
/// `iov` describes valid immutable bytes that stay valid until completion;
/// every positive-length base is non-null. Image and completion obey
/// `rbd_aio_write`.
#[cfg(all(feature = "experimental-aio", feature = "librbd-cxx"))]
pub(crate) unsafe fn aio_write_vectored(
    image: *mut c_void,
    offset: u64,
    iov: &[Iovec],
    op_flags: c_int,
    completion: *mut c_void,
) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let (spans, _) = match collect_spans(iov) {
        Ok(spans) => spans,
        Err(status) => return status,
    };
    unsafe {
        submit_aio_write(
            image,
            offset,
            AioWriteSource::Vector {
                spans,
                fua: op_flags & OP_FLAG_FADVISE_FUA != 0,
            },
            completion,
        )
    }
}

/// Image size of a target that refuses DATA writes, or `None` for a writable
/// head.
///
/// A read-only handle and a snapshot-mapped image answer `-EROFS`, and the
/// pinned dispatcher checks an offset past the image end first (spec section
/// 1). The writer's own clip check cannot cover these targets: they carry no
/// writer, or refuse the write before one is reached.
fn unwritable_image_size(handle: &ImageHandle) -> Option<u64> {
    if let Some(view) = handle.selected_view() {
        return Some(super::read_view_size(&view));
    }
    handle
        .writer
        .is_none()
        .then(|| super::read_view_size(handle))
}

/// The submission status of a DATA request against a target that refuses
/// writes: an offset at or past the image end with a positive length is
/// `-EINVAL`, and `len == 0` is never refused. This clip check precedes the
/// read-only/snapshot `-EROFS` in the pinned dispatcher (spec section 1).
fn clip_refusal(offset: u64, length: u64, size: u64) -> Option<c_int> {
    (length != 0 && offset >= size).then_some(-libc::EINVAL)
}

#[cfg(feature = "experimental-aio")]
unsafe fn submit_aio_write(
    image: *mut c_void,
    offset: u64,
    source: AioWriteSource,
    completion: *mut c_void,
) -> c_int {
    let ticket = match unsafe { Ticket::claim(completion) } {
        Ok(ticket) => ticket,
        Err(status) => return status,
    };
    if image.is_null() {
        return ticket.fail(-libc::EINVAL, None);
    }
    if let Err(status) = crate::serial_worker::ensure() {
        return ticket.fail(status, None);
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    if let Err(status) = ticket.bind_image_strand(image, &handle.strand) {
        return ticket.fail(status, None);
    }
    ticket.bind_image_events(handle);
    // The pinned dispatcher refuses an offset past the image end before it
    // refuses a read-only or snapshot-mapped target (spec section 1). A
    // writable head runs the same clip check under its writer against the
    // current layout; a read-only or snapshot view never reaches it, so its
    // order is decided here.
    if let Some(size) = unwritable_image_size(handle)
        && let Ok(length) = source.length()
        && let Some(status) = clip_refusal(offset, length, size)
    {
        return ticket.fail(status, None);
    }
    let submission = match source.cache_extent(offset) {
        Some((offset, length, fua)) => handle.activity.reserve_data_write(offset, length, fua),
        None => handle.activity.reserve_data_submission(),
    };
    let submission = match submission {
        Ok(submission) => submission,
        Err(status) => return ticket.fail(status, None),
    };
    // The write sequence settles before invoking user code. This callback pin
    // keeps the image alive until that callback returns.
    let callback_pin = match CallbackPin::reserve(&handle.activity) {
        Ok(permit) => permit,
        Err(status) => {
            drop(submission);
            return ticket.fail(status, None);
        }
    };
    // A callback that submits the next write runs on the provider's callback
    // domain. Taking the writer mutex there can wait behind a synchronous
    // class call whose completion needs that same domain (the allocation path
    // does exactly that), so such a write is queued instead of submitted
    // inline.
    let submission = if crate::aio_completion::in_image_callback(image as usize) {
        submission
    } else {
        match unsafe {
            submit_pipelined(
                handle,
                offset,
                &source,
                submission,
                &ticket.completion,
                &callback_pin,
            )
        } {
            Ok(()) => {
                ticket.commit();
                return 0;
            }
            Err(submission) => submission,
        }
    };
    let retained = Arc::clone(&ticket.completion);
    let image_address = image as usize;
    let worker_pin = callback_pin.clone();
    let sequence = submission.sequence_for_worker();
    let ready = submission.worker_readiness();
    crate::serial_worker::submit_when(
        Arc::as_ptr(&handle.activity) as usize,
        sequence,
        crate::serial_worker::Phase::Write,
        ready,
        Box::new(move || {
            let handle = unsafe { &*(image_address as *const ImageHandle) };
            // Writes queued behind serial work (lock acquisition, a first
            // write to an object) pipeline as soon as that work drained;
            // otherwise a full queue would keep every later write serial.
            let submission = if submission.await_pipeline_turn() {
                match unsafe {
                    submit_pipelined(handle, offset, &source, submission, &retained, &worker_pin)
                } {
                    Ok(()) => return,
                    Err(submission) => submission,
                }
            } else {
                submission
            };
            let result = match submission.admit_data(|| {
                let writer = handle.writer.as_ref().ok_or(-libc::EROFS)?;
                writer
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .validate_data_request(offset, source.request()?)
            }) {
                Ok(write_permit) => {
                    let handle = unsafe { &*(image_address as *const ImageHandle) };
                    write_permit.wait_turn();
                    let result = match &handle.writer {
                        Some(writer) => {
                            let mut writer =
                                writer.lock().unwrap_or_else(|poison| poison.into_inner());
                            match source.length() {
                                Ok(length) => native_import_mutation(
                                    handle,
                                    &mut writer,
                                    offset,
                                    length,
                                    |writer| unsafe { source.write(writer, offset) },
                                )
                                .map_or_else(|status| status, |_| 0),
                                Err(status) => status,
                            }
                        }
                        None => -libc::EROFS,
                    };
                    // Retire both accepted and execution sequences before
                    // callbacks, including callbacks that close this image.
                    drop(write_permit);
                    result
                }
                Err(status) => status,
            };
            retained.finish(result as isize, Some(worker_pin));
        }),
    );
    ticket.commit();
    0
}

/// Pipelined AIO write (adr 0532): admitted and submitted on the caller's
/// thread under the writer mutex, completed by the last RADOS callback,
/// without a worker thread and without waiting for earlier writes. A write
/// that does not qualify returns its unchanged submission for the serial
/// worker path ([`FlatImageWriter::pipelined_write_permit`],
/// [`super::WriteSubmission::admit_pipelined`]).
///
/// # Safety
/// The data sources obey `rbd_aio_write`: valid and immutable until completion.
#[cfg(feature = "experimental-aio")]
unsafe fn submit_pipelined(
    handle: &ImageHandle,
    offset: u64,
    source: &AioWriteSource,
    submission: super::WriteSubmission,
    completion: &Arc<crate::aio_completion::Completion>,
    callback_pin: &CallbackPin,
) -> Result<(), super::WriteSubmission> {
    let Some(writer) = handle.writer.as_ref() else {
        return Err(submission);
    };
    if handle.native_import_view.is_some()
        || !matches!(
            source,
            AioWriteSource::Contiguous { .. } | AioWriteSource::Vector { .. }
        )
    {
        return Err(submission);
    }
    let Ok(length) = source.length() else {
        return Err(submission);
    };
    if !submission.may_pipeline() {
        return Err(submission);
    }
    let writer_handle = Arc::clone(writer);
    let mut writer = writer.lock().unwrap_or_else(|p| p.into_inner());
    // Admission also reports the raw start of the write: the layout the
    // submission walks places an encrypted head's ciphertext at its LUKS data
    // offset, its logical offset only keys the cipher staged below.
    let Some((permit, raw)) = writer.pipelined_write_permit(offset, length) else {
        return Err(submission);
    };
    // An encrypted head admits only whole data units for the pipelined path
    // (`pipelined_write_permit`): the plaintext is staged as ciphertext below.
    let cryptor = writer.cryptor_handle();
    // Admitted for early acknowledgement by the client cache: the commit may
    // follow the application's completion, the activity permit stays held
    // until it does (flush, close and every drain wait for it).
    let early = submission.early_ack();
    let activity_permit = submission.admit_pipelined()?;
    let retained = Arc::clone(completion);
    let pin = callback_pin.clone();
    let mut done: Option<crate::pipelined_write::WriteDone> =
        Some(Box::new(move |status, acked| {
            // Retire the write sequence before the callback, as the serial
            // path does. A failure after the acknowledgement is the pending
            // error of the next covering flush.
            activity_permit.settle(if acked { status.min(0) } else { 0 });
            if !acked {
                retained.finish(status as isize, Some(pin));
            }
        }));
    let submitted = unsafe {
        source.with_fragments(|fragments| {
            let done = done.take()?;
            let ciphertext = match &cryptor {
                Some(_) => match writer.stage_pipelined_ciphertext(offset, fragments) {
                    Ok(ciphertext) => Some(ciphertext),
                    Err(error) => {
                        done(error, false);
                        return None;
                    }
                },
                None => None,
            };
            // The provider copies the payload at submission: the staged
            // ciphertext lives only for this call.
            let payload: &[&[u8]] = match &ciphertext {
                Some(bytes) => &[bytes.as_slice()],
                None => fragments,
            };
            Some(writer.submit_pipelined_write(
                permit,
                raw,
                payload,
                Arc::clone(&writer_handle),
                early,
                done,
            ))
        })
    }
    .flatten();
    drop(writer);
    match submitted {
        // The provider copied the data at submission: the application's
        // buffer is free once the write is acknowledged.
        Some(fanout) => {
            if early && fanout.try_early_ack() {
                completion.finish(0, Some(callback_pin.clone()));
            }
        }
        // The shape and a nonzero length were checked before admission: only
        // a failed descriptor allocation leaves the admitted write
        // unsubmitted.
        None => {
            if let Some(done) = done.take() {
                done(-libc::ENOMEM, false);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejected_open_preserves_output_and_null_io_does_not_publish_handle() {
        let sentinel = ptr::dangling_mut::<u8>().cast::<c_void>();
        let mut image = sentinel;
        assert_eq!(
            unsafe { rbd_open(ptr::null_mut(), c"disk".as_ptr(), &mut image, ptr::null()) },
            -libc::EINVAL
        );
        assert_eq!(image, sentinel);
        assert_eq!(
            unsafe { rbd_open_by_id(ptr::null_mut(), c"image".as_ptr(), &mut image, ptr::null()) },
            -libc::EINVAL
        );
        assert_eq!(image, sentinel);
        assert_eq!(
            unsafe { rbd_write(ptr::null_mut(), 0, 0, ptr::null()) },
            -libc::EINVAL as isize
        );
        assert_eq!(unsafe { rbd_flush(ptr::null_mut()) }, -libc::EINVAL);
    }

    /// The snapshot-selected read-only fallback keys on the refusal cause,
    /// never on the errno: only the migrating header (`-EROFS`, stock) is
    /// served read-only. A PREPARING migration destination answers `-EROFS`
    /// too (`WritePurpose::validate`) and must not be read as a snapshot open;
    /// the `-EOPNOTSUPP` refusals (JOURNALING without EXCLUSIVE_LOCK, an
    /// unknown header flag) keep their result as well.
    #[test]
    fn snapshot_fallback_serves_migrating_and_capability_refusals() {
        assert!(snapshot_fallback(OpenRefusal::MigratingHeader, true));
        // A writable open of a migrating source without a snapshot is stock's
        // -EROFS.
        assert_eq!(OpenRefusal::MigratingHeader.errno(), -libc::EROFS);
        assert!(!snapshot_fallback(OpenRefusal::MigratingHeader, false));
        // A PREPARING destination (stock retries its refresh without bound).
        let preparing = OpenRefusal::from(-libc::EROFS);
        assert_eq!(preparing.errno(), -libc::EROFS);
        assert!(!snapshot_fallback(preparing, true));
        // Missing writer capabilities (-EOPNOTSUPP) are served read-only, as
        // before the errno switch.
        assert_eq!(
            OpenRefusal::JournalingWithoutLock.errno(),
            -libc::EOPNOTSUPP
        );
        assert!(snapshot_fallback(OpenRefusal::JournalingWithoutLock, true));
        assert!(snapshot_fallback(
            OpenRefusal::Refused(-libc::EOPNOTSUPP),
            true
        ));
        assert!(!snapshot_fallback(
            OpenRefusal::Refused(-libc::EOPNOTSUPP),
            false
        ));
    }

    #[test]
    fn write2_null_image_precedes_buffer_and_length_validation() {
        // A null image is the highest-precedence rejection: it returns
        // -EINVAL regardless of the other arguments. The pinned reference has
        // undefined behavior (it dereferences the image in its tracepoint), so
        // this safe boundary is an intentional divergence, not a match.
        let buffer = c"abc";
        assert_eq!(
            unsafe { rbd_write2(ptr::null_mut(), 0, 0, ptr::null(), 0) },
            -libc::EINVAL as isize
        );
        assert_eq!(
            unsafe { rbd_write2(ptr::null_mut(), 0, buffer.count_bytes(), buffer.as_ptr(), 0) },
            -libc::EINVAL as isize
        );
        // The base synchronous write shares the same precedence.
        assert_eq!(
            unsafe { rbd_write(ptr::null_mut(), 0, buffer.count_bytes(), buffer.as_ptr()) },
            -libc::EINVAL as isize
        );
    }

    #[cfg(feature = "experimental-aio")]
    #[test]
    fn vectored_writev_rejects_invalid_shapes_before_touching_caller_memory() {
        // Matched reference contract (`get_iovec_length`): a nonpositive
        // count and an aggregate-length wrap return -EINVAL as the direct
        // submission status, leaving the completion untouched. The null-array
        // and null-base refusals are safe divergences: the pinned reference
        // dereferences both without validation. The isize::MAX aggregate cap
        // is this adapter's stricter slice bound; the reference would submit
        // such a shape and fail later through the completion.
        let entry = Iovec {
            iov_base: std::ptr::NonNull::<u8>::dangling().as_ptr().cast(),
            iov_len: 4,
        };
        assert_eq!(
            unsafe { rbd_aio_writev(ptr::null_mut(), &entry, 0, 0, ptr::null_mut()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_aio_writev(ptr::null_mut(), &entry, -1, 0, ptr::null_mut()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_aio_writev(ptr::null_mut(), ptr::null(), 1, 0, ptr::null_mut()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_aio_writev(ptr::null_mut(), &entry, 1, 0, ptr::null_mut()) },
            -libc::EINVAL
        );
        let chunk = usize::MAX / 2 + 1;
        let halves = [
            Iovec {
                iov_base: std::ptr::NonNull::<u8>::dangling().as_ptr().cast(),
                iov_len: chunk,
            },
            Iovec {
                iov_base: std::ptr::NonNull::<u8>::dangling().as_ptr().cast(),
                iov_len: chunk,
            },
        ];
        assert_eq!(
            unsafe { rbd_aio_writev(ptr::null_mut(), halves.as_ptr(), 2, 0, ptr::null_mut()) },
            -libc::EINVAL
        );
        let large = isize::MAX as usize;
        let dangling = std::ptr::NonNull::<u8>::dangling().as_ptr().cast();
        let wrap = [
            Iovec {
                iov_base: dangling,
                iov_len: large,
            },
            Iovec {
                iov_base: dangling,
                iov_len: large,
            },
            Iovec {
                iov_base: dangling,
                iov_len: large,
            },
        ];
        assert_eq!(
            unsafe { rbd_aio_writev(ptr::null_mut(), wrap.as_ptr(), 3, 0, ptr::null_mut()) },
            -libc::EINVAL
        );
    }

    #[test]
    fn writesame_validates_pattern_before_borrowing_a_slice() {
        let pattern = std::ptr::NonNull::<u8>::dangling()
            .as_ptr()
            .cast::<c_char>();
        assert!(!valid_writesame_request(
            pattern,
            isize::MAX as usize + 1,
            0,
            isize::MAX as usize,
        ));
        assert!(valid_writesame_request(pattern, 4, 8, isize::MAX as usize,));
    }

    #[test]
    fn synchronous_writesame_uses_the_pinned_int_max_length_limit() {
        let pattern = std::ptr::NonNull::<u8>::dangling()
            .as_ptr()
            .cast::<c_char>();
        assert!(valid_writesame_request(
            pattern,
            1,
            i32::MAX as usize,
            i32::MAX as usize,
        ));
        assert!(!valid_writesame_request(
            pattern,
            1,
            i32::MAX as usize + 1,
            i32::MAX as usize,
        ));
    }

    #[cfg(feature = "experimental-aio")]
    #[test]
    fn aio_write_with_crc32c_rejects_a_null_completion() {
        assert_eq!(
            unsafe {
                rbd_aio_write_with_crc32c(ptr::null_mut(), 0, 0, ptr::null(), 0, ptr::null_mut(), 0)
            },
            -libc::EINVAL
        );
    }

    #[cfg(feature = "experimental-aio")]
    #[test]
    fn only_plain_writes_are_cache_extents_and_fua_is_carried() {
        let plain = AioWriteSource::Contiguous {
            base: 0,
            length: 4096,
            fua: true,
        };
        assert_eq!(plain.cache_extent(8192), Some((8192, 4096, true)));
        let vector = AioWriteSource::Vector {
            spans: vec![
                InputSpan {
                    base: 0,
                    length: 10,
                },
                InputSpan {
                    base: 0,
                    length: 20,
                },
            ]
            .into(),
            fua: true,
        };
        assert_eq!(vector.cache_extent(1), Some((1, 30, true)));
        let discard = AioWriteSource::Sparse {
            length: 1,
            thick: None,
        };
        assert_eq!(discard.cache_extent(0), None);
        // LIBRADOS_OP_FLAG_FADVISE_FUA of the pinned librados.h.
        assert_eq!(OP_FLAG_FADVISE_FUA, 0x80);
    }

    #[cfg(feature = "librbd-cxx")]
    #[test]
    fn vectored_sync_rejections_precede_any_handle_use() {
        // A null image is the highest-precedence rejection.
        assert_eq!(
            unsafe { write_vectored(ptr::null_mut(), 0, &[], 0) },
            -libc::EINVAL as isize
        );
        assert_eq!(
            unsafe { compare_and_write_vectored(ptr::null_mut(), 0, &[], &[], ptr::null_mut(), 0) },
            -libc::EINVAL as isize
        );
        // A positive-length null base is refused before any handle use.
        let null_iov = || Iovec {
            iov_base: ptr::null_mut(),
            iov_len: 4,
        };
        let guard = 0x1234_5678usize as *mut c_void;
        assert_eq!(
            unsafe { write_vectored(guard, 0, &[null_iov()], 0) },
            -libc::EINVAL as isize
        );
        assert_eq!(
            unsafe {
                compare_and_write_vectored(
                    guard,
                    0,
                    &[null_iov()],
                    &[null_iov()],
                    ptr::null_mut(),
                    0,
                )
            },
            -libc::EINVAL as isize
        );
        // Unequal comparison and replacement lengths never reach admission.
        let buffer = [1u8, 2, 3];
        let part = |len| Iovec {
            iov_base: buffer.as_ptr().cast_mut().cast::<c_void>(),
            iov_len: len,
        };
        assert_eq!(
            unsafe {
                compare_and_write_vectored(guard, 0, &[part(2)], &[part(3)], ptr::null_mut(), 0)
            },
            -libc::EINVAL as isize
        );
    }

    #[cfg(feature = "experimental-aio")]
    #[test]
    fn span_collection_bounds_and_clipping() {
        let buffer = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let base = buffer.as_ptr();
        let iov = |at: usize, len| Iovec {
            iov_base: unsafe { base.add(at) }.cast_mut().cast::<c_void>(),
            iov_len: len,
        };
        let (spans, total) = collect_spans(&[iov(0, 3), iov(3, 0), iov(5, 3)]).unwrap();
        assert_eq!(total, 6);
        assert_eq!(spans.len(), 2, "zero-length fragments are skipped");
        let clip = |bytes| {
            let source = AioWriteSource::Vector {
                spans: spans
                    .iter()
                    .map(|span| InputSpan {
                        base: span.base,
                        length: span.length,
                    })
                    .collect(),
                fua: false,
            };
            match source.clipped(bytes) {
                AioWriteSource::Vector { spans, .. } => spans
                    .iter()
                    .map(|span| (span.base - base as usize, span.length))
                    .collect::<Vec<_>>(),
                _ => unreachable!(),
            }
        };
        assert_eq!(clip(4), vec![(0, 3), (5, 1)]);
        assert!(clip(0).is_empty());
        assert!(collect_spans(&[]).unwrap().0.is_empty());
    }

    /// Unknown `zero_flags` bits are a completion error: the submission is
    /// accepted and the completion carries -EINVAL, checked before the image
    /// handle is used (spec 3.5).
    #[cfg(feature = "experimental-aio")]
    #[test]
    fn aio_write_zeroes_reports_bad_flags_through_the_completion() {
        use crate::aio_completion::{
            rbd_aio_create_completion, rbd_aio_get_return_value, rbd_aio_release,
            rbd_aio_wait_for_complete,
        };
        let mut completion = ptr::null_mut();
        assert_eq!(
            unsafe { rbd_aio_create_completion(ptr::null_mut(), None, &mut completion) },
            0
        );
        let image = ptr::dangling_mut::<u8>().cast::<c_void>();
        assert_eq!(
            unsafe { rbd_aio_write_zeroes(image, 0, 4096, completion, 0b10, 0) },
            0
        );
        assert_eq!(unsafe { rbd_aio_wait_for_complete(completion) }, 0);
        assert_eq!(
            unsafe { rbd_aio_get_return_value(completion) },
            -libc::EINVAL as isize
        );
        unsafe { rbd_aio_release(completion) };
    }

    /// The zeroes length has no submission limit: only the request itself
    /// fails the completion (spec 3.5).
    #[cfg(feature = "experimental-aio")]
    #[test]
    fn aio_write_zeroes_has_no_length_limit() {
        use crate::aio_completion::{
            rbd_aio_create_completion, rbd_aio_get_return_value, rbd_aio_release,
            rbd_aio_wait_for_complete,
        };
        let mut completion = ptr::null_mut();
        assert_eq!(
            unsafe { rbd_aio_create_completion(ptr::null_mut(), None, &mut completion) },
            0
        );
        assert_eq!(
            unsafe { rbd_aio_write_zeroes(ptr::null_mut(), 0, usize::MAX, completion, 0, 0) },
            0
        );
        assert_eq!(unsafe { rbd_aio_wait_for_complete(completion) }, 0);
        assert_eq!(
            unsafe { rbd_aio_get_return_value(completion) },
            -libc::EINVAL as isize
        );
        unsafe { rbd_aio_release(completion) };
    }

    /// A read-only or snapshot target refuses an offset past the image end
    /// with -EINVAL before the -EROFS of the write refusal (spec section 1).
    #[cfg(feature = "experimental-aio")]
    #[test]
    fn the_clip_refusal_precedes_the_write_refusal() {
        assert_eq!(clip_refusal(4096, 1, 4096), Some(-libc::EINVAL));
        assert_eq!(clip_refusal(u64::MAX, 4096, 4096), Some(-libc::EINVAL));
        assert_eq!(clip_refusal(0, 1, 0), Some(-libc::EINVAL));
        assert_eq!(clip_refusal(4096, 0, 4096), None);
        assert_eq!(clip_refusal(4095, 4096, 4096), None);
        // A request that starts inside the image is clipped, not refused.
        assert_eq!(clip_refusal(4095, 8192, 4096), None);
    }
}
