// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned C clone and copy entry points backed by class operations.

use crate::{
    FlatImageWriter,
    create_api::normalize_features,
    image_api::{
        ImageHandle, context_errno, head_errno, read_errno,
        wire::{MetadataEntries, dec, enc},
    },
    image_options::{self, Value},
    rados_context::{CreateGeometry, HeadSource, RadosContextPair},
    writer_recovery::{TemporaryWriter, WriterAccess},
};
use rustyrados::diag;
use rustyrbd::migration_terminal::ImageRef;
use rustyrbd::{HeadObservation, ParentSpec, SnapshotInfo, SnapshotNamespace};
use std::{
    collections::BTreeMap,
    ffi::{CStr, CString, c_char, c_int, c_void},
    ptr,
};

/// The pinned `librbd_progress_fn_t`: `(offset, total, arg)`.
type Progress = Option<unsafe extern "C" fn(u64, u64, *mut c_void) -> c_int>;

const FEATURE_LAYERING: u64 = 1;
const FEATURE_JOURNALING: u64 = 1 << 6;
const FEATURES_ALL: u64 = 0xfff;
pub(crate) const CLONE_CHILD_OP_FEATURE: u64 = 1 << 1;

// Pinned image-option names (librbd.h).
const OPT_FORMAT: c_int = 0;
const OPT_FEATURES: c_int = 1;
const OPT_ORDER: c_int = 2;
const OPT_STRIPE_UNIT: c_int = 3;
const OPT_STRIPE_COUNT: c_int = 4;
const OPT_DATA_POOL: c_int = 10;
const OPT_FLATTEN: c_int = 11;
const OPT_CLONE_FORMAT: c_int = 12;
const OPT_MIRROR_MODE: c_int = 13;

/// The parent snapshot reference: a user name (clone/2/3) or an ID (clone4).
enum ParentSnap<'a> {
    Name(&'a CStr),
    Id(u64),
}

/// One pinned clone request, shared by the four `rbd_clone` entry points.
struct CloneRequest<'a> {
    p_io: *mut c_void,
    p_name: *const c_char,
    snap: ParentSnap<'a>,
    c_io: *mut c_void,
    c_name: *const c_char,
    features: Option<u64>,
    c_order: Option<*mut c_int>,
    stripe_unit: u64,
    stripe_count: u64,
    opts: Option<BTreeMap<c_int, Value>>,
}

fn option_number(opts: Option<&BTreeMap<c_int, Value>>, key: c_int) -> Option<u64> {
    opts.and_then(|values| values.get(&key))
        .and_then(|value| match value {
            Value::Number(value) => Some(*value),
            _ => None,
        })
}

/// A supplied empty pool string still overrides destination defaults.
pub(crate) fn destination_pool_option(opts: Option<&BTreeMap<c_int, Value>>) -> Option<&CStr> {
    match opts.and_then(|values| values.get(&OPT_DATA_POOL)) {
        Some(Value::String(pool)) => Some(pool.as_c_str()),
        _ => None,
    }
}

/// Validate one candidate snapshot ID and read its protection state.
fn check_snapshot(
    contexts: &mut RadosContextPair,
    image_id: &[u8],
    head: &HeadObservation,
    id: u64,
) -> Result<(u64, bool, u64), c_int> {
    if !head.snap_context().ids.contains(&id) {
        return Err(-libc::ENOENT);
    }
    let entry = contexts
        .observe_snapshot_info_allocated(image_id, id)
        .map_err(read_errno)?;
    if entry.value.namespace != SnapshotNamespace::User {
        return Err(-libc::EINVAL);
    }
    let reply = contexts
        .read_header_class(image_id, c"get_protection_status", &id.to_le_bytes())
        .map_err(read_errno)?;
    let protected = matches!(reply.as_slice(), [2]);
    Ok((id, protected, entry.value.image_size))
}

/// Resolve the parent snapshot to its ID and protection state. A missing user
/// snapshot reports `-ENOENT`; a non-user snapshot reports `-EINVAL`.
fn resolve_parent_snap(
    contexts: &mut RadosContextPair,
    image_id: &[u8],
    head: &HeadObservation,
    snap: &ParentSnap,
) -> Result<(u64, bool, u64), c_int> {
    match snap {
        ParentSnap::Id(id) => check_snapshot(contexts, image_id, head, *id),
        ParentSnap::Name(name) => {
            let requested = name.to_bytes();
            for id in head.snap_context().ids.iter().rev() {
                let entry = contexts
                    .observe_snapshot_info_allocated(image_id, *id)
                    .map_err(read_errno)?;
                if entry.value.namespace == SnapshotNamespace::User && entry.value.name == requested
                {
                    return check_snapshot(contexts, image_id, head, *id);
                }
            }
            Err(-libc::ENOENT)
        }
    }
}

/// Read every user metadata entry of one header object, paged through
/// `metadata_list`.
fn read_all_metadata(
    contexts: &mut RadosContextPair,
    object: &CStr,
) -> Result<MetadataEntries, c_int> {
    let mut after = Vec::new();
    let mut result = Vec::new();
    loop {
        let mut input = Vec::new();
        enc(&after, &mut input)?;
        input.extend_from_slice(&64u64.to_le_bytes());
        let reply = contexts
            .read_class_object_in(object, c"rbd", c"metadata_list", &input)
            .map_err(read_errno)?;
        let entries = decode_metadata_page(&reply, &after)?;
        let count = entries.len();
        if count == 0 {
            break;
        }
        result.extend(entries);
        let Some(last) = result.last() else {
            return Err(-libc::EIO);
        };
        after = last.0.clone();
        if count < 64 {
            break;
        }
    }
    Ok(result)
}

/// Validate the entire page before publishing entries or advancing the cursor.
/// Strict key order is the class contract and proves pagination makes progress.
fn decode_metadata_page(reply: &[u8], after: &[u8]) -> Result<MetadataEntries, c_int> {
    let prefix = reply.get(..4).ok_or(-libc::EIO)?;
    let count = u32::from_le_bytes(prefix.try_into().map_err(|_| -libc::EIO)?) as usize;
    if count > 64 {
        return Err(-libc::EIO);
    }
    let mut rest = &reply[4..];
    let mut entries: MetadataEntries = Vec::with_capacity(count);
    for _ in 0..count {
        let key = dec(&mut rest)?;
        let value = dec(&mut rest)?;
        let previous = entries.last().map_or(after, |(key, _)| key.as_slice());
        if key.as_slice() <= previous {
            return Err(-libc::EIO);
        }
        entries.push((key, value));
    }
    if !rest.is_empty() {
        return Err(-libc::EIO);
    }
    Ok(entries)
}

/// Copy the user metadata of one image onto another with `metadata_set`.
///
/// ID adapter over [`copy_metadata_object`] for the format-2 only callers
/// (clone: a format-1 parent is refused before the child is created).
pub(crate) fn copy_metadata(
    src: &mut RadosContextPair,
    src_id: &[u8],
    dst: &mut RadosContextPair,
    dst_id: &[u8],
) -> c_int {
    let src_object = match CString::new(ImageRef::by_id(src_id).header_object_name()) {
        Ok(object) => object,
        Err(_) => return -libc::EINVAL,
    };
    let dst_object = match CString::new(ImageRef::by_id(dst_id).header_object_name()) {
        Ok(object) => object,
        Err(_) => return -libc::EINVAL,
    };
    copy_metadata_object(src, &src_object, dst, &dst_object)
}

/// The two header objects of a copy: each image keeps its user metadata on its
/// own header object, `<name>.rbd` for format 1 and `rbd_header.<id>` for
/// format 2 (spec ffi-format1-image.md, "On-disk identity and header").
fn copy_metadata_objects(
    src_head: HeadSource,
    src_id: &[u8],
    dst_head: HeadSource,
    dst_id: &[u8],
) -> Result<(CString, CString), c_int> {
    Ok((
        src_head.header_object(src_id)?,
        dst_head.header_object(dst_id)?,
    ))
}

/// Copy the user metadata of one image onto another, addressing each side by
/// its format. A copy into a format-1 destination reads the source metadata
/// from the source's header object and writes it to `<dst>.rbd`; the ID form
/// above would address `rbd_header.<name>` for either side.
pub(crate) fn copy_metadata_between(
    src: &mut RadosContextPair,
    src_head: HeadSource,
    src_id: &[u8],
    dst: &mut RadosContextPair,
    dst_head: HeadSource,
    dst_id: &[u8],
) -> c_int {
    match copy_metadata_objects(src_head, src_id, dst_head, dst_id) {
        Ok((src_object, dst_object)) => copy_metadata_object(src, &src_object, dst, &dst_object),
        Err(status) => status,
    }
}

/// Copy the metadata omap of one header object to another. The format-1
/// source of a migration carries its metadata on `<name>.rbd`; the destination
/// is always format 2 (`rbd_header.<id>`). One implementation for both.
pub(crate) fn copy_metadata_object(
    src: &mut RadosContextPair,
    src_object: &CStr,
    dst: &mut RadosContextPair,
    dst_object: &CStr,
) -> c_int {
    let entries = match read_all_metadata(src, src_object) {
        Ok(entries) => entries,
        Err(status) => return status,
    };
    copy_metadata_entries(entries, |input| {
        dst.write_metadata_class_object(dst_object, c"rbd", c"metadata_set", input)
    })
}

/// The per-image mirror instance metadata key prefix: `.rbd_mirror.` + the
/// pool's mirror UUID. It is rbd-mirror runtime state, not user metadata, and
/// is never inherited by a clone, copy or deep copy.
const MIRROR_INSTANCE_KEY_PREFIX: &[u8] = b".rbd_mirror.";

fn copy_metadata_entries(entries: MetadataEntries, mut write: impl FnMut(&[u8]) -> c_int) -> c_int {
    for (key, value) in entries {
        // The mirror instance key (`.rbd_mirror.` + the pool mirror UUID)
        // holds the rbd-mirror runtime state of ONE image, not user metadata:
        // a clone, copy or deep copy does not inherit the source's key (live
        // S7: stock's `rbd_clone3` leaves the child without it). The
        // destination gets its own key through its own mirror lifecycle.
        if key.starts_with(MIRROR_INSTANCE_KEY_PREFIX) {
            continue;
        }
        let mut input = Vec::new();
        input.extend_from_slice(&1u32.to_le_bytes());
        if enc(&key, &mut input).is_err() || enc(&value, &mut input).is_err() {
            return -libc::E2BIG;
        }
        let status = write(&input);
        if status != 0 {
            return status;
        }
    }
    0
}

/// Attach the parent to the child header with the pinned `parent_attach`.
pub(crate) fn attach_parent(
    child: &mut RadosContextPair,
    child_id: &[u8],
    parent_pool: i64,
    parent_namespace: &[u8],
    parent_id: &[u8],
    snapshot_id: u64,
    overlap: u64,
) -> c_int {
    let spec = ParentSpec {
        pool: parent_pool,
        namespace: parent_namespace.to_vec(),
        image_id: parent_id.to_vec(),
        snapshot_id,
    };
    attach_parent_spec(child, child_id, &spec, overlap, false)
}

/// Attach or re-attach a parent spec with the pinned `parent_attach`.
/// `reattach` replaces an existing parent key with a new head overlap, which
/// the migration snapshot copy needs per source revision (spec "Parent and
/// overlap mapping": size first, then attach the requested overlap).
pub(crate) fn attach_parent_spec(
    child: &mut RadosContextPair,
    child_id: &[u8],
    parent: &ParentSpec,
    overlap: u64,
    reattach: bool,
) -> c_int {
    let payload = match rustyrbd::parent_attach_input(parent, overlap, reattach) {
        Ok(payload) => payload,
        Err(_) => return -libc::E2BIG,
    };
    child.write_header_class_in(child_id, c"rbd", c"parent_attach", &payload)
}

/// Register the child on the parent for clone format 2: the clone-child
/// operation feature on the child header, then `child_attach` on the parent.
pub(crate) fn attach_child_v2(
    child: &mut RadosContextPair,
    child_id: &[u8],
    parent: &mut RadosContextPair,
    parent_id: &[u8],
    snapshot_id: u64,
    child_pool: i64,
    child_namespace: &[u8],
) -> c_int {
    let mut features = Vec::new();
    features.extend_from_slice(&CLONE_CHILD_OP_FEATURE.to_le_bytes());
    features.extend_from_slice(&CLONE_CHILD_OP_FEATURE.to_le_bytes());
    if child.write_header_class_in(child_id, c"rbd", c"op_features_set", &features) != 0 {
        return -libc::EIO;
    }
    let spec = rustyrbd::ChildImageSpec {
        pool: child_pool,
        namespace: child_namespace.to_vec(),
        image_id: child_id.to_vec(),
    };
    let payload = match rustyrbd::child_link_input(snapshot_id, &spec) {
        Ok(payload) => payload,
        Err(_) => return -libc::E2BIG,
    };
    let status = parent.write_header_class_in(parent_id, c"rbd", c"child_attach", &payload);
    if status != 0 {
        return status;
    }
    parent.notify_image_update(parent_id)
}

/// Register the child on the pool's `rbd_children` object for clone format 1.
pub(crate) fn attach_child_v1(
    child: &mut RadosContextPair,
    parent_pool: i64,
    parent_id: &[u8],
    snapshot_id: u64,
    child_id: &[u8],
) -> c_int {
    // add_child order: parent pool id, parent image id, snap id, child image id.
    let mut payload = Vec::with_capacity(8 + 4 + parent_id.len() + 8 + 4 + child_id.len());
    payload.extend_from_slice(&parent_pool.to_le_bytes());
    if enc(parent_id, &mut payload).is_err() {
        return -libc::E2BIG;
    }
    payload.extend_from_slice(&snapshot_id.to_le_bytes());
    if enc(child_id, &mut payload).is_err() {
        return -libc::E2BIG;
    }
    child.write_metadata_class_object(c"rbd_children", c"rbd", c"add_child", &payload)
}

/// The cross-object legacy child index cannot fence unprotect itself.
/// Refresh protection AFTER registration; the unprotect scan or this check
/// must observe the competing operation before either can report success.
fn register_v1_clone(
    register: impl FnOnce() -> c_int,
    refresh_protected: impl FnOnce() -> Result<bool, c_int>,
) -> c_int {
    let status = register();
    if status != 0 {
        return status;
    }
    match refresh_protected() {
        Ok(true) => 0,
        Ok(false) | Err(_) => -libc::EINVAL,
    }
}

/// Every failed post-create stage owns rollback; preserve its original errno
/// even when retiring the child independently fails.
fn complete_new_clone(operation: impl FnOnce() -> c_int, cleanup: impl FnOnce() -> c_int) -> c_int {
    let status = operation();
    if status != 0 {
        let cleanup = cleanup();
        if cleanup != 0 {
            diag!("WARNING RBD clone rollback failed ({cleanup}); original={status}");
        }
    }
    status
}

/// Remove a child created by a failed clone open: directory entry, header,
/// object map, and id object. Best effort; the first failure is reported.
pub(crate) fn remove_child_image(
    contexts: &mut RadosContextPair,
    name: &CStr,
    id: Option<&[u8]>,
) -> c_int {
    let mut status = 0;
    if let Some(id) = id {
        let id_text = String::from_utf8_lossy(id);
        if let Ok(header) = CString::new(format!("rbd_header.{id_text}")) {
            let s = contexts.remove_pool_object(&header);
            if s != 0 {
                status = s;
            }
        }
        if let Ok(map) = CString::new(format!("rbd_object_map.{id_text}")) {
            let s = contexts.remove_pool_object(&map);
            if s != 0 && status == 0 {
                status = s;
            }
        }
        let s = contexts.remove_image_directory_entry(name, id);
        if s != 0 && status == 0 {
            status = s;
        }
    }
    let name_text = String::from_utf8_lossy(name.to_bytes());
    if let Ok(id_object) = CString::new(format!("rbd_id.{name_text}")) {
        let s = contexts.remove_pool_object(&id_object);
        if s != 0 && status == 0 {
            status = s;
        }
    }
    status
}

/// Keep the opening failure while reporting any independent cleanup error.
fn failed_child_open(contexts: &mut RadosContextPair, name: &CStr, id: Option<&[u8]>) -> c_int {
    let cleanup = remove_child_image(contexts, name, id);
    if cleanup != 0 {
        diag!(
            "WARNING RBD child open rollback failed ({cleanup}); original={}",
            -libc::EIO
        );
    }
    -libc::EIO
}

/// The clone's steps after the child exists (create-lifecycle.md "Clone").
/// The create ran with the internal skip flag, so the mirror step is the
/// clone's only enable.
trait CloneChildStage {
    /// Attach the parent snapshot reference to the child header.
    fn attach_parent(&mut self) -> c_int;
    /// Register the child on the parent (format 2) or in `rbd_children` (1).
    fn attach_child(&mut self) -> c_int;
    /// Copy the parent image's user metadata onto the child.
    fn copy_metadata(&mut self) -> c_int;
    /// C1-C4: the mirror step, decided by
    /// [`enable_clone_mirror`](crate::image_api::mirror_image_enable::enable_clone_mirror).
    fn enable_mirror(&mut self, explicit: Option<u64>, journaling: bool) -> c_int;
}

/// Run the clone's post-create steps in the pinned order. The mirror step is
/// last, so a failure before it never leaves a mirror record; the caller
/// removes a failed child through the mirror-aware removal.
fn run_clone_child_stage(
    io: &mut impl CloneChildStage,
    explicit: Option<u64>,
    journaling: bool,
) -> c_int {
    let status = io.attach_parent();
    if status != 0 {
        return status;
    }
    let status = io.attach_child();
    if status != 0 {
        return status;
    }
    let status = io.copy_metadata();
    if status != 0 {
        return status;
    }
    io.enable_mirror(explicit, journaling)
}

/// The clone child steps over the caller's contexts and IDs.
struct CloneChild<'a> {
    child: &'a mut RadosContextPair,
    child_id: &'a [u8],
    parent: &'a mut RadosContextPair,
    parent_id: &'a [u8],
    parent_pool: i64,
    parent_namespace: &'a [u8],
    snapshot_id: u64,
    parent_size: u64,
    clone_format: u64,
}

impl CloneChildStage for CloneChild<'_> {
    fn attach_parent(&mut self) -> c_int {
        attach_parent(
            self.child,
            self.child_id,
            self.parent_pool,
            self.parent_namespace,
            self.parent_id,
            self.snapshot_id,
            self.parent_size,
        )
    }

    fn attach_child(&mut self) -> c_int {
        let (parent_pool, snapshot_id, clone_format) =
            (self.parent_pool, self.snapshot_id, self.clone_format);
        let (child_id, parent_id) = (self.child_id, self.parent_id);
        let (child_pool, child_namespace) = self.child.metadata_location();
        let child_namespace = child_namespace.to_vec();
        let child = &mut *self.child;
        let parent = &mut *self.parent;
        if clone_format == 1 {
            let status = register_v1_clone(
                || attach_child_v1(child, parent_pool, parent_id, snapshot_id, child_id),
                || {
                    let refreshed = parent
                        .observe_read_only_head_by_id_allocated(parent_id.to_vec())
                        .map_err(head_errno)?;
                    check_snapshot(parent, parent_id, &refreshed.head, snapshot_id)
                        .map(|(_, protected, _)| protected)
                },
            );
            if status != 0 {
                return status;
            }
            // The format-1 registration is visible through `rbd_children`.
            parent.notify_image_update(parent_id)
        } else {
            attach_child_v2(
                child,
                child_id,
                parent,
                parent_id,
                snapshot_id,
                child_pool,
                &child_namespace,
            )
        }
    }

    fn copy_metadata(&mut self) -> c_int {
        copy_metadata(self.parent, self.parent_id, self.child, self.child_id)
    }

    fn enable_mirror(&mut self, explicit: Option<u64>, journaling: bool) -> c_int {
        crate::image_api::mirror_image_enable::enable_clone_mirror(
            self.child,
            self.child_id,
            explicit,
            journaling,
        )
    }
}

/// The shared clone core. The child inherits the parent snapshot's size,
/// order, stripe geometry, and feature mask (unless the caller supplies one).
unsafe fn clone_impl(request: CloneRequest) -> c_int {
    let CloneRequest {
        p_io,
        p_name,
        snap,
        c_io,
        c_name,
        features,
        c_order,
        stripe_unit,
        stripe_count,
        opts,
    } = request;
    if p_io.is_null() || c_io.is_null() || p_name.is_null() || c_name.is_null() {
        return -libc::EINVAL;
    }
    let p_name = unsafe { CStr::from_ptr(p_name) };
    let c_name = unsafe { CStr::from_ptr(c_name) };
    if p_name.to_bytes().is_empty() || c_name.to_bytes().is_empty() {
        return -libc::EINVAL;
    }
    if opts
        .as_ref()
        .is_some_and(|values| values.contains_key(&OPT_FLATTEN))
    {
        return -libc::EINVAL;
    }
    // The clone enables after the parent attach and the metadata copy (C1-C3);
    // D2 validates the value in create before the first mutation.
    let mirror_mode = option_number(opts.as_ref(), OPT_MIRROR_MODE);
    let mut parent_ctx = match unsafe { RadosContextPair::duplicate_from(p_io) } {
        Ok(ctx) => ctx,
        Err(error) => return context_errno(error),
    };
    // The parent identity resolves through the directory first. A format-1
    // parent has no `rbd_id.<name>` and therefore answers `-ENOENT` before the
    // child is created - the v21.2.0 reference result (write path addendum,
    // "rbd_clone* with v1 parent", corrected by the WP-5 S9 note; the older
    // `-EINVAL` wording is the v1 guard the reference never reaches).
    let parent_id = match parent_ctx.image_directory_id(p_name) {
        Ok(id) => id,
        Err(status) => return status,
    };
    if option_number(opts.as_ref(), OPT_FORMAT).is_some_and(|format| format != 2) {
        return -libc::EINVAL;
    }
    if features
        .or_else(|| option_number(opts.as_ref(), OPT_FEATURES))
        .is_some_and(|features| features & !FEATURES_ALL != 0)
    {
        return -libc::ENOSYS;
    }
    let mut child_ctx = match unsafe { RadosContextPair::duplicate_from(c_io) } {
        Ok(ctx) => ctx,
        Err(error) => return context_errno(error),
    };
    let clone_format = match crate::create_api::clone_format(
        &child_ctx,
        option_number(opts.as_ref(), OPT_CLONE_FORMAT),
    ) {
        Ok(format) => format,
        Err(status) => return status,
    };
    if clone_format == 1 && parent_ctx.metadata_location().1 != child_ctx.metadata_location().1 {
        return -libc::EXDEV;
    }
    let parent_observed = match parent_ctx.observe_read_only_head_by_id_allocated(parent_id.clone())
    {
        Ok(observed) => observed,
        Err(error) => return head_errno(error),
    };
    let parent_head = &parent_observed.head;
    if parent_head.header().features & FEATURE_LAYERING == 0 {
        return -libc::ENOSYS;
    }
    let (snapshot_id, snap_protected, parent_size) =
        match resolve_parent_snap(&mut parent_ctx, &parent_id, parent_head, &snap) {
            Ok(value) => value,
            Err(status) => return status,
        };
    if clone_format == 1 && !snap_protected {
        return -libc::EINVAL;
    }
    let parent_features = parent_head.header().features;
    let parent_order = parent_head.header().order;
    let parent_stripe_unit = parent_head
        .stripe()
        .map(|geometry| geometry.unit)
        .unwrap_or(1u64 << parent_order);
    let parent_stripe_count = parent_head
        .stripe()
        .map(|geometry| geometry.count)
        .unwrap_or(1);
    let features = features
        .or_else(|| option_number(opts.as_ref(), OPT_FEATURES))
        .unwrap_or(parent_features);
    if features & !FEATURES_ALL != 0 {
        return -libc::ENOSYS;
    }
    if features & FEATURE_LAYERING == 0 {
        return -libc::ENOSYS;
    }
    let geometry = CreateGeometry {
        size: parent_size,
        features,
        order: parent_order,
        stripe_unit: parent_stripe_unit,
        stripe_count: parent_stripe_count,

        journal: None,
        mirror_mode,
        // No enable inside create: the clone's mirror step runs after the
        // parent attach and the metadata copy (C1-C3).
        mirror_skip: true,
    };
    let mut values = opts.unwrap_or_default();
    if c_order.is_some() {
        let requested = c_order
            .filter(|pointer| !pointer.is_null())
            .map_or(0, |pointer| unsafe { *pointer } as u64);
        values.insert(OPT_ORDER, Value::Number(requested));
        values.insert(OPT_STRIPE_UNIT, Value::Number(stripe_unit));
        values.insert(OPT_STRIPE_COUNT, Value::Number(stripe_count));
    }
    let create_status =
        crate::create_api::create_inherited_destination(&mut child_ctx, c_name, &geometry, &values);
    if create_status != 0 {
        // The pinned create reports -EEXIST for a taken child name.
        return create_status;
    }
    let child_id = match child_ctx.observe_image_id(c_name.to_bytes()) {
        Ok(value) => value.value,
        Err(_) => return failed_child_open(&mut child_ctx, c_name, None),
    };
    if child_ctx
        .observe_read_only_head_by_id_allocated(child_id.clone())
        .is_err()
    {
        return failed_child_open(&mut child_ctx, c_name, Some(&child_id));
    }
    let (parent_pool, parent_namespace) = parent_ctx.metadata_location();
    let parent_namespace = parent_namespace.to_vec();
    complete_new_clone(
        || {
            let mut stage = CloneChild {
                child: &mut child_ctx,
                child_id: &child_id,
                parent: &mut parent_ctx,
                parent_id: &parent_id,
                parent_pool,
                parent_namespace: &parent_namespace,
                snapshot_id,
                parent_size,
                clone_format,
            };
            run_clone_child_stage(&mut stage, mirror_mode, features & FEATURE_JOURNALING != 0)
        },
        // Normal retirement detaches the actual registration before deleting
        // the header. Its expected ID fences a replaced destination name, and
        // the trash move disables mirroring before the image is removed.
        || crate::image_api::remove_failed_clone(c_io, c_name, &child_id),
    )
}

/// Clone a parent snapshot into a new child image with explicit features.
///
/// # Safety
/// `p_io` and `c_io` are live ioctxs; `p_name`, `p_snapname`, and `c_name` are
/// NUL-terminated; a non-null `c_order` is writable for one `int`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_clone(
    p_ioctx: *mut c_void,
    p_name: *const c_char,
    p_snapname: *const c_char,
    c_ioctx: *mut c_void,
    c_name: *const c_char,
    features: u64,
    c_order: *mut c_int,
) -> c_int {
    if p_snapname.is_null() {
        return -libc::EINVAL;
    }
    unsafe {
        clone_impl(CloneRequest {
            p_io: p_ioctx,
            p_name,
            snap: ParentSnap::Name(CStr::from_ptr(p_snapname)),
            c_io: c_ioctx,
            c_name,
            features: Some(features),
            c_order: Some(c_order),
            stripe_unit: 0,
            stripe_count: 0,
            opts: None,
        })
    }
}

/// Clone with explicit stripe geometry.
///
/// # Safety
/// The pointer requirements of `rbd_clone` apply.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_clone2(
    p_ioctx: *mut c_void,
    p_name: *const c_char,
    p_snapname: *const c_char,
    c_ioctx: *mut c_void,
    c_name: *const c_char,
    features: u64,
    c_order: *mut c_int,
    stripe_unit: u64,
    stripe_count: u64,
) -> c_int {
    if p_snapname.is_null() {
        return -libc::EINVAL;
    }
    unsafe {
        clone_impl(CloneRequest {
            p_io: p_ioctx,
            p_name,
            snap: ParentSnap::Name(CStr::from_ptr(p_snapname)),
            c_io: c_ioctx,
            c_name,
            features: Some(features),
            c_order: Some(c_order),
            stripe_unit,
            stripe_count,
            opts: None,
        })
    }
}

/// Clone from an owned image-options map.
///
/// # Safety
/// `p_ioctx`, `p_name`, `p_snapname`, and `c_name` follow `rbd_clone`;
/// `c_opts` is a live options handle created by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_clone3(
    p_ioctx: *mut c_void,
    p_name: *const c_char,
    p_snapname: *const c_char,
    c_ioctx: *mut c_void,
    c_name: *const c_char,
    c_opts: *mut c_void,
) -> c_int {
    if p_snapname.is_null() {
        return -libc::EINVAL;
    }
    let opts = match unsafe { image_options::snapshot(c_opts) } {
        Ok(opts) => opts,
        Err(status) => return status,
    };
    unsafe {
        clone_impl(CloneRequest {
            p_io: p_ioctx,
            p_name,
            snap: ParentSnap::Name(CStr::from_ptr(p_snapname)),
            c_io: c_ioctx,
            c_name,
            features: None,
            c_order: None,
            stripe_unit: 0,
            stripe_count: 0,
            opts: Some(opts),
        })
    }
}

/// Clone a parent snapshot by ID from an owned image-options map.
///
/// # Safety
/// `p_ioctx`, `p_name`, and `c_name` are NUL-terminated; `c_opts` is a live
/// options handle; the mirror identity strings are NUL-terminated or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_clone4(
    p_ioctx: *mut c_void,
    p_name: *const c_char,
    p_snap_id: u64,
    c_ioctx: *mut c_void,
    c_name: *const c_char,
    c_opts: *mut c_void,
    _non_primary_global_image_id: *const c_char,
    _primary_mirror_uuid: *const c_char,
) -> c_int {
    let opts = match unsafe { image_options::snapshot(c_opts) } {
        Ok(opts) => opts,
        Err(status) => return status,
    };
    unsafe {
        clone_impl(CloneRequest {
            p_io: p_ioctx,
            p_name,
            snap: ParentSnap::Id(p_snap_id),
            c_io: c_ioctx,
            c_name,
            features: None,
            c_order: None,
            stripe_unit: 0,
            stripe_count: 0,
            opts: Some(opts),
        })
    }
}

/// One pinned copy request, shared by the eight `rbd_copy` entry points.
struct CopyRequest {
    src: *mut c_void,
    dest_io: Option<*mut c_void>,
    dest_handle: Option<*mut c_void>,
    destname: Option<*const c_char>,
    opts: Option<BTreeMap<c_int, Value>>,
    sparse_size: u64,
    progress: Option<(Progress, *mut c_void)>,
}

/// Copy through the admitted destination writer, preserving snapshots and maps.
pub(crate) fn copy_data(
    src: *mut c_void,
    writer: WriterAccess<'_>,
    size: u64,
    progress: Option<(Progress, *mut c_void)>,
    sparse_granularity: Option<u64>,
) -> c_int {
    let mut offset = 0;
    let period = writer.copy_period();
    let chunk = sparse_granularity
        .filter(|size| *size != 0)
        .unwrap_or(period)
        .min(1024 * 1024);
    // Bound temporary memory independently of image/object size.
    let mut buffer = vec![0; (size.min(chunk)) as usize];
    while offset < size {
        let length = (size - offset)
            .min(buffer.len() as u64)
            .min(period - offset % period) as usize;
        let read = unsafe { crate::rbd_read(src, offset, length, buffer.as_mut_ptr().cast()) };
        if read != length as isize {
            return if read < 0 { read as c_int } else { -libc::EIO };
        }
        if sparse_granularity.is_none() || buffer[..length].iter().any(|byte| *byte != 0) {
            match writer.with(|writer| writer.write(offset, &buffer[..length])) {
                Ok(written) if written == length => {}
                Ok(_) => return -libc::EIO,
                Err(status) => return status,
            }
        }
        offset += length as u64;
        if let Some((Some(callback), arg)) = progress
            && (offset.is_multiple_of(period) || offset == size)
        {
            let status = unsafe { callback((offset - 1) / period * period, size, arg) };
            if status != 0 {
                return status;
            }
        }
    }
    0
}

/// Copy uses the source's selected version and the destination's write turn.
unsafe fn copy_impl(request: CopyRequest) -> c_int {
    let CopyRequest {
        src,
        dest_io,
        dest_handle,
        destname,
        opts,
        sparse_size,
        progress,
    } = request;
    if src.is_null() {
        return -libc::EINVAL;
    }
    if opts.as_ref().is_some_and(|opts| {
        option_number(Some(opts), OPT_FLATTEN).is_some()
            || option_number(Some(opts), OPT_CLONE_FORMAT).is_some()
    }) {
        return -libc::EINVAL;
    }
    let source = unsafe { &*src.cast::<ImageHandle>() };
    let _source_pin = match source.activity.reserve() {
        Ok(pin) => pin,
        Err(status) => return status,
    };
    let selection = source.selected_view();
    let original_source = selection.as_deref().unwrap_or(source);
    // Metadata/catalogs may have changed since open. Retain a writer-backed
    // I/O source (including its installed crypto state), but observe fresh
    // geometry and snapshot records. Read-only I/O uses that fresh view too.
    let metadata = match original_source.refreshed_view() {
        Ok(view) => view,
        Err(status) => return status,
    };
    let io_source = if original_source.writer().is_some() {
        original_source
    } else {
        &*metadata
    };
    let src = std::ptr::from_ref(io_source).cast_mut().cast();
    let source = &*metadata;
    let src_size = crate::image_api::read_view_size(source);
    let mut source_ctx = match source.contexts().duplicate_metadata_pair() {
        Ok(ctx) => ctx,
        Err(error) => return context_errno(error),
    };
    if let Some(pointer) = dest_handle {
        if pointer.is_null() {
            return -libc::EINVAL;
        }
        let dest = unsafe { &*pointer.cast::<ImageHandle>() };
        if std::ptr::eq(original_source, dest) {
            return -libc::EINVAL;
        }
        let _destination_pin = match dest.activity.reserve() {
            Ok(pin) => pin,
            Err(status) => return status,
        };
        let Some(writer) = dest.writer() else {
            return -libc::EROFS;
        };
        let writer = WriterAccess::new(&dest.activity, writer);
        if let Err(status) = writer.with(|writer| {
            writer.refresh()?;
            if writer.logical_size()? < src_size {
                return Err(-libc::EINVAL);
            }
            Ok(())
        }) {
            return status;
        }
        let status = copy_data(src, writer, src_size, progress, None);
        if status != 0 {
            return status;
        }
        let mut contexts = match dest.contexts().duplicate_metadata_pair() {
            Ok(ctx) => ctx,
            Err(error) => return context_errno(error),
        };
        // Each side's metadata lives on its own header object: an open
        // format-1 destination keeps it on `<name>.rbd`.
        return writer
            .with(|_| {
                Ok(copy_metadata_between(
                    &mut source_ctx,
                    source.head_source(),
                    &source.observed().image_id,
                    &mut contexts,
                    dest.head_source(),
                    &dest.observed().image_id,
                ))
            })
            .unwrap_or_else(|status| status);
    }
    let (Some(dest_io), Some(name)) = (dest_io, destname) else {
        return -libc::EINVAL;
    };
    if dest_io.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    let name = unsafe { CStr::from_ptr(name) };
    if name.is_empty() {
        return -libc::EINVAL;
    }
    let mut contexts = match unsafe { RadosContextPair::duplicate_from(dest_io) } {
        Ok(ctx) => ctx,
        Err(error) => return context_errno(error),
    };
    let geometry = CreateGeometry {
        size: src_size,
        features: source.observed().head.header().features,
        order: source.observed().head.header().order,
        stripe_unit: source.layout().stripe_unit(),
        stripe_count: source.layout().stripe_count(),

        journal: None,
        mirror_mode: None,
        // A copy destination has no parent: create runs its own mirror stage.
        mirror_skip: false,
    };
    // A `FORMAT=1` destination reaches the forced format-1 create (spec
    // ffi-format1-image.md "Forced create" step 2) and is opened by name
    // below; without `RBD_FORCE_ALLOW_V1` the create answers `-EINVAL`.
    let status = unsafe {
        crate::create_api::create_copy_destination(dest_io, name, &geometry, opts.as_ref())
    };
    if status != 0 {
        return status;
    }
    let write_ctx = match contexts.duplicate_metadata_pair() {
        Ok(ctx) => ctx,
        Err(error) => return context_errno(error),
    };
    let writer = match FlatImageWriter::open_by_name(write_ctx, name.to_bytes()) {
        Ok(writer) => TemporaryWriter::new(writer),
        Err(refusal) => return refusal.errno(),
    };
    let id = writer.image_id();
    // The destination's metadata object follows its format: `<name>.rbd` for
    // a format-1 destination, `rbd_header.<id>` otherwise.
    let destination_head = writer.head_source().unwrap_or(HeadSource::V2);
    let status = copy_data(src, writer.access(), src_size, progress, Some(sparse_size));
    let status = if status == 0 {
        writer
            .access()
            .with(|_| {
                Ok(copy_metadata_between(
                    &mut source_ctx,
                    source.head_source(),
                    &source.observed().image_id,
                    &mut contexts,
                    destination_head,
                    &id,
                ))
            })
            .unwrap_or_else(|status| status)
    } else {
        status
    };
    let closed = writer.close();
    if status != 0 { status } else { closed }
}

/// Copy one image's head data and metadata into a new destination image.
///
/// # Safety
/// `src` is a live image handle; `dest_io` is a live ioctx and `destname` is
/// NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_copy(
    src: *mut c_void,
    dest_io: *mut c_void,
    destname: *const c_char,
) -> c_int {
    unsafe {
        copy_impl(CopyRequest {
            src,
            dest_io: Some(dest_io),
            dest_handle: None,
            destname: Some(destname),
            opts: None,
            sparse_size: 0,
            progress: None,
        })
    }
}

/// Copy one image's head data and metadata into an already open destination.
///
/// # Safety
/// `src` and `dest` are live image handles.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_copy2(src: *mut c_void, dest: *mut c_void) -> c_int {
    unsafe {
        copy_impl(CopyRequest {
            src,
            dest_io: None,
            dest_handle: Some(dest),
            destname: None,
            opts: None,
            sparse_size: 0,
            progress: None,
        })
    }
}

/// Copy into a new destination created from an owned options map.
///
/// # Safety
/// `src` is live; `dest_io` is a live ioctx; `destname` is NUL-terminated;
/// `dest_opts` is a live options handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_copy3(
    src: *mut c_void,
    dest_io: *mut c_void,
    destname: *const c_char,
    dest_opts: *mut c_void,
) -> c_int {
    let opts = match unsafe { image_options::snapshot(dest_opts) } {
        Ok(opts) => opts,
        Err(status) => return status,
    };
    unsafe {
        copy_impl(CopyRequest {
            src,
            dest_io: Some(dest_io),
            dest_handle: None,
            destname: Some(destname),
            opts: Some(opts),
            sparse_size: 0,
            progress: None,
        })
    }
}

/// Copy into a new destination with a sparse size.
///
/// # Safety
/// The pointer requirements of `rbd_copy3` apply.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_copy4(
    src: *mut c_void,
    dest_io: *mut c_void,
    destname: *const c_char,
    dest_opts: *mut c_void,
    sparse_size: u64,
) -> c_int {
    let opts = match unsafe { image_options::snapshot(dest_opts) } {
        Ok(opts) => opts,
        Err(status) => return status,
    };
    unsafe {
        copy_impl(CopyRequest {
            src,
            dest_io: Some(dest_io),
            dest_handle: None,
            destname: Some(destname),
            opts: Some(opts),
            sparse_size,
            progress: None,
        })
    }
}

/// Copy with a progress callback into a new destination.
///
/// # Safety
/// `src` is live; `dest_io` is a live ioctx; `destname` is NUL-terminated;
/// `cb` is a live callback or null and `cbdata` stays valid for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_copy_with_progress(
    src: *mut c_void,
    dest_io: *mut c_void,
    destname: *const c_char,
    cb: Progress,
    cbdata: *mut c_void,
) -> c_int {
    unsafe {
        copy_impl(CopyRequest {
            src,
            dest_io: Some(dest_io),
            dest_handle: None,
            destname: Some(destname),
            opts: None,
            sparse_size: 0,
            progress: Some((cb, cbdata)),
        })
    }
}

/// Copy with a progress callback into an already open destination.
///
/// # Safety
/// `src` and `dest` are live; `cb` is a live callback or null and `cbdata`
/// stays valid for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_copy_with_progress2(
    src: *mut c_void,
    dest: *mut c_void,
    cb: Progress,
    cbdata: *mut c_void,
) -> c_int {
    unsafe {
        copy_impl(CopyRequest {
            src,
            dest_io: None,
            dest_handle: Some(dest),
            destname: None,
            opts: None,
            sparse_size: 0,
            progress: Some((cb, cbdata)),
        })
    }
}

/// Copy with a progress callback into a new destination from options.
///
/// # Safety
/// The pointer requirements of `rbd_copy_with_progress` apply, plus a live
/// `dest_opts` options handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_copy_with_progress3(
    src: *mut c_void,
    dest_io: *mut c_void,
    destname: *const c_char,
    dest_opts: *mut c_void,
    cb: Progress,
    cbdata: *mut c_void,
) -> c_int {
    let opts = match unsafe { image_options::snapshot(dest_opts) } {
        Ok(opts) => opts,
        Err(status) => return status,
    };
    unsafe {
        copy_impl(CopyRequest {
            src,
            dest_io: Some(dest_io),
            dest_handle: None,
            destname: Some(destname),
            opts: Some(opts),
            sparse_size: 0,
            progress: Some((cb, cbdata)),
        })
    }
}

/// Copy with a progress callback, sparse size, and options.
///
/// # Safety
/// The pointer requirements of `rbd_copy_with_progress3` apply, plus a
/// `sparse_size`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_copy_with_progress4(
    src: *mut c_void,
    dest_io: *mut c_void,
    destname: *const c_char,
    dest_opts: *mut c_void,
    sparse_size: u64,
    cb: Progress,
    cbdata: *mut c_void,
) -> c_int {
    let opts = match unsafe { image_options::snapshot(dest_opts) } {
        Ok(opts) => opts,
        Err(status) => return status,
    };
    unsafe {
        copy_impl(CopyRequest {
            src,
            dest_io: Some(dest_io),
            dest_handle: None,
            destname: Some(destname),
            opts: Some(opts),
            sparse_size,
            progress: Some((cb, cbdata)),
        })
    }
}

/// One pinned deep-copy request, shared by the two `rbd_deep_copy` entry
/// points.
struct DeepCopyRequest {
    src: *mut c_void,
    dest_io: *mut c_void,
    destname: *const c_char,
    opts: BTreeMap<c_int, Value>,
    progress: (Progress, *mut c_void),
}

struct SourceSnapshot {
    name: Vec<u8>,
    protected: bool,
    size: u64,
}

/// Read the source's user snapshots in creation order with their protection
/// state and logical size.
///
/// A format-1 source has no per-ID snapshot record: its versions are the
/// header's `snap_list`, which the opened handle already carries as its stored
/// list (the one `rbd_snap_list`/`rbd_snap_get_info` serve, cls_rbd.md B.9b).
/// The stored list is present exactly for a format-1 handle, so it is the
/// format decision here.
fn source_user_snapshots(
    contexts: &mut RadosContextPair,
    source: &ImageHandle,
    through: Option<u64>,
) -> Result<Vec<SourceSnapshot>, c_int> {
    if let Some(snapshots) = source.legacy_snapshots() {
        return Ok(legacy_source_snapshots(snapshots, through));
    }
    let image_id = &source.observed().image_id;
    let mut result = Vec::new();
    for id in source.observed().head.snap_context().ids.iter().rev() {
        if through.is_some_and(|last| *id > last) {
            continue;
        }
        let entry = contexts
            .observe_snapshot_info_allocated(image_id, *id)
            .map_err(read_errno)?;
        if entry.value.namespace != SnapshotNamespace::User {
            continue;
        }
        let reply = contexts
            .read_header_class(image_id, c"get_protection_status", &id.to_le_bytes())
            .map_err(read_errno)?;
        let protected = matches!(reply.as_slice(), [status @ 0..=2] if *status != 0);
        result.push(SourceSnapshot {
            name: entry.value.name.clone(),
            protected,
            size: entry.value.image_size,
        });
    }
    Ok(result)
}

/// The format-1 source versions in creation order: the header's snapshot
/// records are stored newest-first and the handle's stored list is ascending,
/// so the list is already the creation order. Every format-1 record is a USER
/// snapshot and none can be protected (a v1 header has no namespace and no
/// LAYERING feature), which is what the destination reproduces.
fn legacy_source_snapshots(
    snapshots: &[SnapshotInfo],
    through: Option<u64>,
) -> Vec<SourceSnapshot> {
    snapshots
        .iter()
        .filter(|snapshot| through.is_none_or(|last| snapshot.id <= last))
        .map(|snapshot| SourceSnapshot {
            name: snapshot.name.clone(),
            protected: false,
            size: snapshot.image_size,
        })
        .collect()
}

/// Attach the parent to a freshly created child header and register the child
/// on the parent header (clone format 2). The migration prepare Q4 creates a
/// clone destination this way.
pub(crate) fn register_clone(
    dest_ctx: &mut RadosContextPair,
    name: &CStr,
    id: &[u8],
    parent: &ParentSpec,
    parent_overlap: u64,
) -> Result<(), c_int> {
    if dest_ctx
        .observe_read_only_head_by_id_allocated(id.to_vec())
        .is_err()
    {
        return Err(failed_child_open(dest_ctx, name, Some(id)));
    }
    let parent_namespace = parent.namespace.clone();
    if attach_parent(
        dest_ctx,
        id,
        parent.pool,
        &parent_namespace,
        &parent.image_id,
        parent.snapshot_id,
        parent_overlap,
    ) != 0
    {
        return Err(-libc::EIO);
    }
    let (child_pool, child_namespace) = dest_ctx.metadata_location();
    let child_namespace = child_namespace.to_vec();
    let mut parent_ctx = match dest_ctx.for_pool_namespace(parent.pool, &parent_namespace) {
        Ok(ctx) => ctx,
        Err(error) => return Err(context_errno(error)),
    };
    let status = attach_child_v2(
        dest_ctx,
        id,
        &mut parent_ctx,
        &parent.image_id,
        parent.snapshot_id,
        child_pool,
        &child_namespace,
    );
    if status != 0 { Err(status) } else { Ok(()) }
}

/// The shared deep-copy core. The destination reproduces the source's data,
/// snapshots, and metadata; `flatten` selects a plain destination that copies
/// the full range, while a non-flatten parented source yields a clone of the
/// same parent after all source versions have been materialized.
unsafe fn deep_copy_impl(request: DeepCopyRequest) -> c_int {
    let DeepCopyRequest {
        src,
        dest_io,
        destname,
        opts,
        progress,
    } = request;
    if src.is_null() || dest_io.is_null() || destname.is_null() {
        return -libc::EINVAL;
    }
    let name = unsafe { CStr::from_ptr(destname) };
    if name.to_bytes().is_empty() {
        return -libc::EINVAL;
    }
    let root = unsafe { &*src.cast::<ImageHandle>() };
    let _pin = match root.activity.reserve() {
        Ok(pin) => pin,
        Err(status) => return status,
    };
    let selected = root.selected_view();
    let original_source = selected.as_deref().unwrap_or(root);
    let metadata = match original_source.refreshed_view() {
        Ok(view) => view,
        Err(status) => return status,
    };
    let io_source = if original_source.writer().is_some() {
        original_source
    } else {
        &*metadata
    };
    let src = std::ptr::from_ref(io_source).cast_mut().cast();
    let src_handle = &*metadata;

    // A migrating source cannot be deep copied.
    let mut src_ctx = match src_handle.contexts().duplicate_metadata_pair() {
        Ok(ctx) => ctx,
        Err(error) => return context_errno(error),
    };
    let src_id = src_handle.observed().image_id.clone();
    if src_ctx
        .read_header_class(&src_id, c"migration_get", &[])
        .is_ok()
    {
        return -libc::EBUSY;
    }

    let src_layout = src_handle.layout();
    let src_size = src_layout.image_size();
    let src_features = src_handle.observed().head.header().features;
    let src_order = src_handle.observed().head.header().order;
    let src_stripe_unit = src_layout.stripe_unit();
    let src_stripe_count = src_layout.stripe_count();
    let src_parent = src_handle.observed().head.parent().cloned();
    let src_parent_overlap = src_handle.parent_overlap();

    // The pinned reference only supports format 2 destinations.
    let format = option_number(Some(&opts), OPT_FORMAT).unwrap_or(2);
    if format != 2 {
        return -libc::EINVAL;
    }
    let features = option_number(Some(&opts), OPT_FEATURES).unwrap_or(src_features);
    if features & !FEATURES_ALL != 0 {
        return -libc::ENOSYS;
    }
    let flatten = option_number(Some(&opts), OPT_FLATTEN).unwrap_or(0) != 0;
    let order = option_number(Some(&opts), OPT_ORDER)
        .and_then(|value| u8::try_from(value).ok())
        .unwrap_or(src_order);
    let stripe_unit = option_number(Some(&opts), OPT_STRIPE_UNIT).unwrap_or(src_stripe_unit);
    let stripe_count = option_number(Some(&opts), OPT_STRIPE_COUNT).unwrap_or(src_stripe_count);
    let nondefault_striping = stripe_unit != (1u64 << order) || stripe_count != 1;
    let features = match normalize_features(features, nondefault_striping) {
        Ok(features) => features,
        Err(status) => return status,
    };

    let mut dest_ctx = match unsafe { RadosContextPair::duplicate_from(dest_io) } {
        Ok(ctx) => ctx,
        Err(error) => return context_errno(error),
    };
    let parent_spec = if flatten { None } else { src_parent };
    let mirror_mode = option_number(Some(&opts), OPT_MIRROR_MODE);
    let geometry = CreateGeometry {
        size: src_size,
        features,
        order,
        stripe_unit,
        stripe_count,
        journal: None,
        mirror_mode,
        // A parented destination is a clone: it enables after the parent
        // attach (C1-C3), never inside create. Without a parent the create
        // mirrors the empty destination before any copy.
        mirror_skip: parent_spec.is_some(),
    };

    // Materialize every version through a flat admitted writer first. Parent
    // attachment happens after copying, so local overrides are never skipped.
    let status = dest_ctx.create_image_destination(
        name,
        &geometry,
        destination_pool_option(Some(&opts)),
        false,
    );
    if status != 0 {
        return status;
    }
    let write_ctx = match dest_ctx.duplicate_metadata_pair() {
        Ok(ctx) => ctx,
        Err(error) => return context_errno(error),
    };
    let writer = match FlatImageWriter::open_by_name(write_ctx, name.to_bytes()) {
        Ok(writer) => TemporaryWriter::new(writer),
        Err(refusal) => return refusal.errno(),
    };
    let dest_id = writer.image_id();
    // A deep copy creates a format-2 destination; the source may be format 1,
    // whose user metadata lives on `<name>.rbd`.
    let destination_head = writer.head_source().unwrap_or(HeadSource::V2);
    let status = (|| {
        let snapshots = match source_user_snapshots(
            &mut src_ctx,
            src_handle,
            src_handle.selected_snapshot_id(),
        ) {
            Ok(snapshots) => snapshots,
            Err(status) => return status,
        };
        let mut highest_extent = src_size;
        for SourceSnapshot {
            name: snap_name,
            protected,
            size,
        } in snapshots
        {
            let contexts = match src_ctx.duplicate_metadata_pair() {
                Ok(ctx) => ctx,
                Err(error) => return context_errno(error),
            };
            let mut snapshot =
                match crate::image_api::open_source_version(contexts, src_handle, Some(&snap_name))
                {
                    Ok(snapshot) => snapshot,
                    Err(status) => return status,
                };
            highest_extent = highest_extent.max(size);
            if let Err(status) = writer.access().with(|writer| {
                writer.set_copy_head_size(size)?;
                writer.prepare_copy_map()
            }) {
                return status;
            }
            let status = copy_data(
                std::ptr::from_mut(&mut *snapshot).cast(),
                writer.access(),
                size,
                None,
                None,
            );
            if status != 0 {
                return status;
            }
            let status = writer
                .access()
                .with(|writer| writer.commit_create_snapshot(&snap_name))
                .map(|committed| {
                    committed.finish(|| dest_ctx.notify_committed_image_update(&dest_id))
                })
                .unwrap_or_else(|status| status);
            if status != 0 {
                return status;
            }
            if protected {
                let status = writer
                    .access()
                    .with(|writer| writer.commit_protect_snapshot(&snap_name, true))
                    .map(|committed| {
                        committed.finish(|| dest_ctx.notify_committed_image_update(&dest_id))
                    })
                    .unwrap_or_else(|status| status);
                if status != 0 {
                    return status;
                }
            }
        }
        if let Err(status) = writer.access().with(|writer| {
            writer.set_copy_head_size(src_size)?;
            writer.prepare_copy_map()
        }) {
            return status;
        }
        let status = copy_data(src, writer.access(), src_size, Some(progress), None);
        if status != 0 {
            return status;
        }
        if let Err(status) = writer
            .access()
            .with(|writer| writer.finish_copy_data(highest_extent))
        {
            return status;
        }
        writer
            .access()
            .with(|_| {
                Ok(copy_metadata_between(
                    &mut src_ctx,
                    src_handle.head_source(),
                    &src_id,
                    &mut dest_ctx,
                    destination_head,
                    &dest_id,
                ))
            })
            .unwrap_or_else(|status| status)
    })();
    let closed = writer.close();
    if status != 0 {
        return status;
    }
    if closed != 0 {
        return closed;
    }
    if let Some(parent) = parent_spec {
        let status = attach_parent(
            &mut dest_ctx,
            &dest_id,
            parent.pool,
            &parent.namespace,
            &parent.image_id,
            parent.snapshot_id,
            src_parent_overlap,
        );
        if status != 0 {
            return status;
        }
        let mut parent_ctx = match dest_ctx.for_parent(&parent) {
            Ok(ctx) => ctx,
            Err(error) => return context_errno(error),
        };
        let (pool, namespace) = dest_ctx.metadata_location();
        let namespace = namespace.to_vec();
        let status = attach_child_v2(
            &mut dest_ctx,
            &dest_id,
            &mut parent_ctx,
            &parent.image_id,
            parent.snapshot_id,
            pool,
            &namespace,
        );
        if status != 0 {
            return status;
        }
        // The destination was created with the internal skip flag: the clone's
        // mirror step runs now that the parent is attached (C1-C3). A failure
        // keeps the destination, as every failed copy does in stock.
        return crate::image_api::mirror_image_enable::enable_clone_mirror(
            &dest_ctx,
            &dest_id,
            mirror_mode,
            features & FEATURE_JOURNALING != 0,
        );
    }
    0
}

/// Deep-copy one image (data, snapshots, metadata) into a new destination.
///
/// # Safety
/// `src` is a live image handle; `dest_io` is a live ioctx and `destname` is
/// NUL-terminated; `dest_opts` is a live options handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_deep_copy(
    src: *mut c_void,
    dest_io: *mut c_void,
    destname: *const c_char,
    dest_opts: *mut c_void,
) -> c_int {
    let opts = match unsafe { image_options::snapshot(dest_opts) } {
        Ok(opts) => opts,
        Err(status) => return status,
    };
    unsafe {
        deep_copy_impl(DeepCopyRequest {
            src,
            dest_io,
            destname,
            opts,
            progress: (None, ptr::null_mut()),
        })
    }
}

/// Deep-copy one image into a new destination with a progress callback.
///
/// # Safety
/// The pointer requirements of `rbd_deep_copy` apply, plus a live `cb`
/// callback or null and `cbdata` that stays valid for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_deep_copy_with_progress(
    src: *mut c_void,
    dest_io: *mut c_void,
    destname: *const c_char,
    dest_opts: *mut c_void,
    cb: Progress,
    cbdata: *mut c_void,
) -> c_int {
    let opts = match unsafe { image_options::snapshot(dest_opts) } {
        Ok(opts) => opts,
        Err(status) => return status,
    };
    unsafe {
        deep_copy_impl(DeepCopyRequest {
            src,
            dest_io,
            destname,
            opts,
            progress: (cb, cbdata),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image_api::mirror_image_enable::clone_mirror_mode;
    use crate::image_api::mirror_pool::{MODE_DISABLED, MODE_IMAGE, MODE_INIT_ONLY, MODE_POOL};

    unsafe extern "C" fn progress(_offset: u64, _total: u64, _arg: *mut c_void) -> c_int {
        0
    }

    /// Records the clone child steps and injects the first failure.
    struct StageRecorder {
        events: Vec<&'static str>,
        failure: Option<(&'static str, c_int)>,
        explicit: Option<Option<u64>>,
        journaling: Option<bool>,
    }

    impl StageRecorder {
        fn new() -> Self {
            Self {
                events: Vec::new(),
                failure: None,
                explicit: None,
                journaling: None,
            }
        }

        fn fail_at(step: &'static str, status: c_int) -> Self {
            Self {
                failure: Some((step, status)),
                ..Self::new()
            }
        }

        fn run(&mut self, step: &'static str) -> c_int {
            self.events.push(step);
            self.failure
                .filter(|(name, _)| *name == step)
                .map_or(0, |(_, status)| status)
        }
    }

    impl CloneChildStage for StageRecorder {
        fn attach_parent(&mut self) -> c_int {
            self.run("attach_parent")
        }
        fn attach_child(&mut self) -> c_int {
            self.run("attach_child")
        }
        fn copy_metadata(&mut self) -> c_int {
            self.run("copy_metadata")
        }
        fn enable_mirror(&mut self, explicit: Option<u64>, journaling: bool) -> c_int {
            self.explicit = Some(explicit);
            self.journaling = Some(journaling);
            self.run("enable")
        }
    }

    #[test]
    fn clone_child_stage_orders_the_mirror_step_after_the_metadata_copy() {
        // C1: the explicit mode reaches the mirror step after the metadata copy.
        let mut stage = StageRecorder::new();
        assert_eq!(run_clone_child_stage(&mut stage, Some(1), true), 0);
        assert_eq!(
            stage.events,
            ["attach_parent", "attach_child", "copy_metadata", "enable"]
        );
        assert_eq!(stage.explicit, Some(Some(1)));
        assert_eq!(stage.journaling, Some(true));

        // C2/C3 without an option: the step still runs last and decides from
        // the child's JOURNALING state (matrix below).
        let mut stage = StageRecorder::new();
        assert_eq!(run_clone_child_stage(&mut stage, None, false), 0);
        assert_eq!(
            stage.events,
            ["attach_parent", "attach_child", "copy_metadata", "enable"]
        );
        assert_eq!(stage.explicit, Some(None));
        assert_eq!(stage.journaling, Some(false));

        // Every failure before the mirror step stops the sequence, so a failed
        // clone never writes a record.
        for step in ["attach_parent", "attach_child", "copy_metadata"] {
            let mut stage = StageRecorder::fail_at(step, -libc::EIO);
            assert_eq!(run_clone_child_stage(&mut stage, Some(0), true), -libc::EIO);
            assert_eq!(stage.events.last(), Some(&step));
            assert!(!stage.events.contains(&"enable"), "{step}");
        }

        // A mirror-step failure is the clone's error and retires the child
        // through the same mirror-aware removal, once.
        let retired = std::cell::Cell::new(false);
        let mut stage = StageRecorder::fail_at("enable", -libc::EACCES);
        assert_eq!(
            complete_new_clone(
                || run_clone_child_stage(&mut stage, Some(1), true),
                || {
                    retired.set(true);
                    0
                },
            ),
            -libc::EACCES
        );
        assert_eq!(stage.events.last(), Some(&"enable"));
        assert!(retired.get());
    }

    #[test]
    fn clone_mirror_mode_follows_c1_to_c3() {
        // C1: an explicit mode is used in every pool mode, and the pool mode is
        // never read.
        for mode in [0u64, 1] {
            for journaling in [false, true] {
                let mut read = false;
                assert_eq!(
                    clone_mirror_mode(Some(mode), journaling, || {
                        read = true;
                        Ok(MODE_POOL)
                    }),
                    Ok(Some(mode))
                );
                assert!(!read, "explicit mode {mode}");
            }
        }
        // C2: without the option a non-JOURNALING child has no mirror step and
        // reads no pool mode.
        let mut read = false;
        assert_eq!(
            clone_mirror_mode(None, false, || {
                read = true;
                Ok(MODE_POOL)
            }),
            Ok(None)
        );
        assert!(!read);
        // C3: only a POOL-mode pool enables JOURNAL for a JOURNALING child.
        for (pool_mode, expected) in [
            (MODE_DISABLED, None),
            (MODE_IMAGE, None),
            (MODE_POOL, Some(0)),
            (MODE_INIT_ONLY, None),
        ] {
            assert_eq!(
                clone_mirror_mode(None, true, || Ok(pool_mode)),
                Ok(expected),
                "pool mode {pool_mode}"
            );
        }
        // The C3 read failure fails the clone.
        assert_eq!(
            clone_mirror_mode(None, true, || Err(-libc::EIO)),
            Err(-libc::EIO)
        );
    }

    #[test]
    fn clone_failure_retires_registration_and_preserves_original_error() {
        use std::cell::Cell;
        for error in [-libc::EINVAL, -libc::EACCES, -libc::EIO] {
            let registered = Cell::new(false);
            let status = complete_new_clone(
                || {
                    registered.set(true);
                    error
                },
                || {
                    assert!(registered.replace(false));
                    -libc::ENOSPC
                },
            );
            assert_eq!(status, error);
            assert!(!registered.get());
        }
        assert_eq!(
            complete_new_clone(|| 0, || panic!("successful clone is retained")),
            0
        );
    }

    #[test]
    fn v1_registration_rechecks_protection_after_unprotect_scan() {
        use std::cell::Cell;
        // The initial protected observation has already succeeded. Unprotect
        // then marked the snapshot UNPROTECTING and scanned an empty cross-pool
        // index before this clone registered: the refresh sees not-PROTECTED.
        let registered = Cell::new(false);
        let result = register_v1_clone(
            || {
                registered.set(true);
                0
            },
            || {
                assert!(registered.get(), "refresh must follow registration");
                Ok(false)
            },
        );
        assert_eq!(result, -libc::EINVAL);
        let checked = Cell::new(false);
        assert_eq!(
            register_v1_clone(
                || -libc::EACCES,
                || {
                    checked.set(true);
                    Ok(true)
                },
            ),
            -libc::EACCES
        );
        assert!(!checked.get());
        for failure in [-libc::ENOENT, -libc::EIO, -libc::EACCES] {
            assert_eq!(register_v1_clone(|| 0, || Err(failure)), -libc::EINVAL);
        }
        assert_eq!(register_v1_clone(|| 0, || Ok(true)), 0);
    }

    #[test]
    fn clone_rejects_null_inputs() {
        assert_eq!(
            unsafe {
                rbd_clone(
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    0,
                    std::ptr::null_mut(),
                )
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_clone(
                    std::ptr::null_mut(),
                    c"parent".as_ptr(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    c"child".as_ptr(),
                    0,
                    std::ptr::null_mut(),
                )
            },
            -libc::EINVAL
        );
    }

    #[test]
    fn copy_rejects_a_null_source() {
        assert_eq!(
            unsafe { rbd_copy(std::ptr::null_mut(), std::ptr::null_mut(), c"dest".as_ptr(),) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_copy_with_progress(
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    c"dest".as_ptr(),
                    Some(progress),
                    std::ptr::null_mut(),
                )
            },
            -libc::EINVAL
        );
    }

    #[test]
    fn nt_metadata_copy_preserves_first_provider_error() {
        for error in [-libc::ENOSPC, -libc::EROFS, -libc::EIO] {
            let mut writes = 0;
            let entries = vec![(b"a".to_vec(), vec![]), (b"b".to_vec(), vec![])];
            assert_eq!(
                copy_metadata_entries(entries, |_| {
                    writes += 1;
                    error
                }),
                error
            );
            assert_eq!(writes, 1);
        }
    }

    /// A copy addresses each side's metadata by its own format: a format-1
    /// image keeps its user metadata on `<name>.rbd`, format 2 on
    /// `rbd_header.<id>` (spec ffi-format1-image.md "On-disk identity and
    /// header"). The ID-only adapter would address `rbd_header.<name>` for a
    /// format-1 side, which is not the object the v1 header lives on.
    #[test]
    fn a_metadata_copy_addresses_each_header_by_its_format() {
        let v1_to_v1 =
            copy_metadata_objects(HeadSource::Legacy, b"src", HeadSource::Legacy, b"dst")
                .expect("format-1 header objects");
        assert_eq!(v1_to_v1.0.to_bytes(), b"src.rbd");
        assert_eq!(v1_to_v1.1.to_bytes(), b"dst.rbd");
        let v2_to_v1 = copy_metadata_objects(HeadSource::V2, b"0a1b2c", HeadSource::Legacy, b"dst")
            .expect("mixed header objects");
        assert_eq!(v2_to_v1.0.to_bytes(), b"rbd_header.0a1b2c");
        assert_eq!(v2_to_v1.1.to_bytes(), b"dst.rbd");
        let v1_to_v2 = copy_metadata_objects(HeadSource::Legacy, b"src", HeadSource::V2, b"0a1b2c")
            .expect("mixed header objects");
        assert_eq!(v1_to_v2.0.to_bytes(), b"src.rbd");
        assert_eq!(v1_to_v2.1.to_bytes(), b"rbd_header.0a1b2c");
        let v2_to_v2 =
            copy_metadata_objects(HeadSource::V2, b"a", HeadSource::V2, b"b").expect("v2 objects");
        assert_eq!(v2_to_v2.0.to_bytes(), b"rbd_header.a");
        assert_eq!(v2_to_v2.1.to_bytes(), b"rbd_header.b");
        // A name with an interior NUL cannot name an object.
        assert_eq!(
            copy_metadata_objects(HeadSource::Legacy, b"a\0b", HeadSource::V2, b"b"),
            Err(-libc::EINVAL)
        );
    }

    #[test]
    fn nt_metadata_copy_skips_the_mirror_instance_key() {
        let entries = vec![
            (b"user".to_vec(), b"v".to_vec()),
            (b".rbd_mirror.pool-uuid".to_vec(), b"{}".to_vec()),
            (b"other".to_vec(), b"w".to_vec()),
        ];
        let mut copied = Vec::new();
        assert_eq!(
            copy_metadata_entries(entries, |input| {
                let mut rest = input.get(4..).unwrap_or_default();
                let key = dec(&mut rest).expect("key");
                copied.push(key);
                0
            }),
            0
        );
        assert_eq!(copied, vec![b"user".to_vec(), b"other".to_vec()]);
    }

    #[test]
    fn nt_metadata_page_requires_strict_cursor_progress() {
        let encode = |keys: &[&[u8]]| {
            let mut reply = (keys.len() as u32).to_le_bytes().to_vec();
            for key in keys {
                enc(key, &mut reply).unwrap();
                enc(b"value", &mut reply).unwrap();
            }
            reply
        };
        // A full repeated page previously kept the clone/copy loop running
        // forever, appending the same entries on every provider reply.
        let repeated = encode(&[b"key".as_slice(); 64]);
        assert_eq!(decode_metadata_page(&repeated, b"key"), Err(-libc::EIO));
        assert_eq!(
            decode_metadata_page(&encode(&[b"b", b"a"]), b""),
            Err(-libc::EIO)
        );
        assert_eq!(
            decode_metadata_page(&encode(&[b"a", b"a"]), b""),
            Err(-libc::EIO)
        );
        let valid = encode(&[b"b", b"c"]);
        assert_eq!(decode_metadata_page(&valid, b"a").unwrap().len(), 2);
        assert!(decode_metadata_page(&encode(&[]), b"c").unwrap().is_empty());
        let mut trailing = valid;
        trailing.push(0);
        assert_eq!(decode_metadata_page(&trailing, b"a"), Err(-libc::EIO));
    }

    /// A format-1 source has no per-ID snapshot record: its versions are the
    /// header's `snap_list`, carried by the opened handle as the stored list
    /// `rbd_snap_list` serves. The deep copy reproduces them in creation
    /// order, with their own sizes, and never marks one protected (a v1
    /// snapshot has no protection and no namespace).
    #[test]
    fn nt_legacy_source_snapshots_keep_creation_order_sizes_and_no_protection() {
        let snapshots = vec![
            SnapshotInfo {
                id: 3,
                namespace: SnapshotNamespace::User,
                name: b"s1".to_vec(),
                image_size: 4 << 20,
                timestamp_seconds: 0,
                timestamp_nanoseconds: 0,
                child_count: 0,
            },
            SnapshotInfo {
                id: 7,
                namespace: SnapshotNamespace::User,
                name: b"s2".to_vec(),
                image_size: 6 << 20,
                timestamp_seconds: 0,
                timestamp_nanoseconds: 0,
                child_count: 0,
            },
        ];
        let copied = legacy_source_snapshots(&snapshots, None);
        assert_eq!(copied.len(), 2);
        assert_eq!(copied[0].name, b"s1".to_vec());
        assert_eq!(copied[0].size, 4 << 20);
        assert_eq!(copied[1].name, b"s2".to_vec());
        assert_eq!(copied[1].size, 6 << 20);
        assert!(copied.iter().all(|snapshot| !snapshot.protected));
        // A selected source version bounds the history, as for format 2.
        let bounded = legacy_source_snapshots(&snapshots, Some(3));
        assert_eq!(bounded.len(), 1);
        assert_eq!(bounded[0].name, b"s1".to_vec());
        assert!(legacy_source_snapshots(&snapshots, Some(1)).is_empty());
    }

    #[test]
    fn deep_copy_rejects_null_inputs() {
        assert_eq!(
            unsafe {
                rbd_deep_copy(
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    c"dest".as_ptr(),
                    std::ptr::null_mut(),
                )
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_deep_copy_with_progress(
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    c"dest".as_ptr(),
                    std::ptr::null_mut(),
                    Some(progress),
                    std::ptr::null_mut(),
                )
            },
            -libc::EINVAL
        );
    }
}
