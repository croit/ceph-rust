// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned C pool-mirror entry points on the `rbd_mirroring` object.

#[cfg(feature = "experimental-write")]
use super::head_object_name;
#[cfg(feature = "experimental-write")]
use super::mirror_image_enable::{FEATURE_JOURNALING, STATE_ENABLED, SnapEntry};
use super::wire::{c_string, dec, dec_i64, dec_u32, enc};
use super::{context_errno, open_contexts, read_errno};
use crate::rados_context::{ClassReadError, RadosContextPair};
#[cfg(feature = "experimental-write")]
use rustyrados::diag;
#[cfg(feature = "experimental-write")]
use rustyrbd::SnapshotNamespace;
use std::{
    ffi::{CStr, CString, c_char, c_int, c_void},
    ptr,
};

const MIRROR_OBJECT: &CStr = c"rbd_mirroring";

/// One decoded peer record: peer ID, direction, site name, client name,
/// mirror UUID, and last-seen timestamp.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct PeerRecord {
    pub(crate) uuid: Vec<u8>,
    pub(crate) direction: u8,
    pub(crate) site_name: Vec<u8>,
    pub(crate) client_name: Vec<u8>,
    pub(crate) mirror_uuid: Vec<u8>,
    pub(crate) last_seen_sec: u32,
    pub(crate) last_seen_nsec: u32,
}

/// Pinned mirror mode values (class `MirrorMode`).
pub(crate) const MODE_DISABLED: u32 = 0;
pub(crate) const MODE_IMAGE: u32 = 1;
pub(crate) const MODE_POOL: u32 = 2;
pub(crate) const MODE_INIT_ONLY: u32 = 3;

/// Maximum number of peer records accepted from one class reply.
const MAX_WIRE_PEERS: usize = 65_536;
/// Minimum bytes occupied by one version-1 peer record.
const MIN_PEER_RECORD_BYTES: usize = 26;

/// Pinned Linux LP64 layout of the public `rbd_mirror_peer_t` struct.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RbdMirrorPeer {
    pub uuid: *mut c_char,
    pub cluster_name: *mut c_char,
    pub client_name: *mut c_char,
}

/// Decode one `MirrorPeer` record. The record is a Ceph versioned struct with
/// a two-byte version header and a four-byte body length, followed by the peer
/// ID, site name, client name, and pool ID; version 2 adds the direction,
/// mirror UUID, and last-seen timestamp. A version-1 record has no direction
/// on the wire: like the reference, it is two-way (`RX_TX`) until a version-2
/// body overwrites it, so it stays in every primary/demoted snapshot peer set.
fn dec_peer(input: &mut &[u8]) -> Result<PeerRecord, c_int> {
    let Some(struct_v) = input.first() else {
        return Err(-libc::EIO);
    };
    *input = &input[1..];
    if *struct_v < 1 || *struct_v > 2 {
        return Err(-libc::EIO);
    }
    let Some(_struct_compat) = input.first() else {
        return Err(-libc::EIO);
    };
    *input = &input[1..];
    let struct_len = dec_u32(input)? as usize;
    let body_start = input.len();
    let uuid = dec(input)?;
    let site_name = dec(input)?;
    let client_name = dec(input)?;
    let _pool_id = dec_i64(input)?;
    let mut direction = DIR_RX_TX;
    let mut mirror_uuid = Vec::new();
    let mut last_seen_sec = 0u32;
    let mut last_seen_nsec = 0u32;
    if *struct_v >= 2 {
        let Some(dir) = input.first() else {
            return Err(-libc::EIO);
        };
        *input = &input[1..];
        direction = *dir;
        mirror_uuid = dec(input)?;
        last_seen_sec = dec_u32(input)?;
        last_seen_nsec = dec_u32(input)?;
    }
    if body_start.saturating_sub(input.len()) != struct_len {
        return Err(-libc::EIO);
    }
    Ok(PeerRecord {
        uuid,
        direction,
        site_name,
        client_name,
        mirror_uuid,
        last_seen_sec,
        last_seen_nsec,
    })
}

/// Decode a peer record vector into full records.
pub(crate) fn dec_peer_records(input: &mut &[u8]) -> Result<Vec<PeerRecord>, c_int> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let count = dec_u32(input)? as usize;
    if count > MAX_WIRE_PEERS || count > input.len() / MIN_PEER_RECORD_BYTES {
        return Err(-libc::EIO);
    }
    let mut records = Vec::new();
    records
        .try_reserve_exact(count)
        .map_err(|_| -libc::ENOMEM)?;
    for _ in 0..count {
        records.push(dec_peer(input)?);
    }
    Ok(records)
}

/// Encode one `MirrorPeer` record (version 2) as a class-method input buffer.
///
/// # Safety
/// Pure byte encoding; no invariants to uphold.
pub(crate) fn enc_mirror_peer(
    out: &mut Vec<u8>,
    uuid: &[u8],
    direction: u8,
    site_name: &[u8],
    client_name: &[u8],
    mirror_uuid: &[u8],
    last_seen: (u32, u32),
) -> Result<(), c_int> {
    let mut body = Vec::new();
    let body_len = uuid
        .len()
        .checked_add(site_name.len())
        .and_then(|length| length.checked_add(client_name.len()))
        .and_then(|length| length.checked_add(mirror_uuid.len()))
        .and_then(|length| length.checked_add(4 + 4 + 4 + 8 + 1 + 8))
        .ok_or(-libc::E2BIG)?;
    body.try_reserve_exact(body_len)
        .map_err(|_| -libc::ENOMEM)?;
    enc(uuid, &mut body)?;
    enc(site_name, &mut body)?;
    enc(client_name, &mut body)?;
    body.extend_from_slice(&(-1i64).to_le_bytes());
    body.push(direction);
    enc(mirror_uuid, &mut body)?;
    body.extend_from_slice(&last_seen.0.to_le_bytes());
    body.extend_from_slice(&last_seen.1.to_le_bytes());
    out.try_reserve_exact(body.len().saturating_add(6))
        .map_err(|_| -libc::ENOMEM)?;
    out.push(2);
    out.push(1);
    let len = u32::try_from(body.len()).map_err(|_| -libc::E2BIG)?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&body);
    Ok(())
}

/// Copy bytes out with the pinned buffer contract.
fn copy_bytes_out(value: &[u8], out: *mut c_char, size: *mut usize) -> c_int {
    let needed = value.len().saturating_add(1);
    if unsafe { *size } < needed {
        unsafe { *size = needed };
        return -libc::ERANGE;
    }
    if out.is_null() {
        return -libc::EINVAL;
    }
    unsafe {
        *size = needed;
        ptr::copy_nonoverlapping(value.as_ptr(), out.cast::<u8>(), value.len());
        out.add(value.len()).write(0);
    }
    0
}

/// Decode a `mirror_mode_get` reply: one little-endian `u32` holding a known
/// mode value.
fn decode_mirror_mode(reply: &[u8]) -> Result<u32, c_int> {
    let mut rest = reply;
    let value = dec_u32(&mut rest)?;
    if !rest.is_empty() {
        return Err(-libc::EIO);
    }
    let known = matches!(
        value,
        MODE_DISABLED | MODE_IMAGE | MODE_POOL | MODE_INIT_ONLY
    );
    if !known {
        return Err(-libc::EINVAL);
    }
    Ok(value)
}

/// Map the `mirror_mode_get` class result to a mode: a missing
/// `rbd_mirroring` object (or a missing mode key, which the class reports as
/// the default) is `DISABLED`, never `-ENOENT`.
fn mirror_mode_from_class_result(reply: Result<Vec<u8>, ClassReadError>) -> Result<u32, c_int> {
    match reply {
        Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => Ok(MODE_DISABLED),
        Err(error) => Err(read_errno(error)),
        Ok(reply) => decode_mirror_mode(&reply),
    }
}

/// Read the pool's mirror mode through `mirror_mode_get`.
pub(crate) fn read_mirror_mode(contexts: &RadosContextPair) -> Result<u32, c_int> {
    mirror_mode_from_class_result(contexts.read_class_object_in(
        MIRROR_OBJECT,
        c"rbd",
        c"mirror_mode_get",
        &[],
    ))
}

fn read_peer_records(contexts: &RadosContextPair) -> Result<Vec<PeerRecord>, c_int> {
    let reply = match contexts.read_class_object_in(MIRROR_OBJECT, c"rbd", c"mirror_peer_list", &[])
    {
        Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => Vec::new(),
        Err(error) => return Err(read_errno(error)),
        Ok(reply) => reply,
    };
    let mut rest = reply.as_slice();
    let records = dec_peer_records(&mut rest)?;
    if !rest.is_empty() {
        return Err(-libc::EIO);
    }
    Ok(records)
}

#[cfg(feature = "experimental-write")]
fn decode_mirror_registration_page(reply: &[u8], after: &[u8]) -> Result<Vec<Vec<u8>>, c_int> {
    const PAGE_SIZE: usize = 1024;
    let mut rest = reply;
    let count = dec_u32(&mut rest)? as usize;
    if count > PAGE_SIZE || count > rest.len() / 8 {
        return Err(-libc::EIO);
    }
    let mut ids: Vec<Vec<u8>> = Vec::new();
    ids.try_reserve_exact(count).map_err(|_| -libc::ENOMEM)?;
    for _ in 0..count {
        let id = dec(&mut rest)?;
        let _global_id = dec(&mut rest)?;
        if id.as_slice() <= ids.last().map_or(after, Vec::as_slice) {
            return Err(-libc::EIO);
        }
        ids.push(id);
    }
    if !rest.is_empty() {
        return Err(-libc::EIO);
    }
    Ok(ids)
}

/// Read mirror registrations in ascending image-ID order, retaining each
/// page's cursor so a changing or malformed provider reply cannot loop.
#[cfg(feature = "experimental-write")]
fn list_mirror_registrations(contexts: &RadosContextPair) -> Result<Vec<Vec<u8>>, c_int> {
    const PAGE_SIZE: u64 = 1024;
    let mut cursor = Vec::new();
    let mut ids = Vec::new();
    loop {
        let mut input = Vec::new();
        enc(&cursor, &mut input)?;
        input.extend_from_slice(&PAGE_SIZE.to_le_bytes());
        let reply = match contexts.read_class_object_in(
            MIRROR_OBJECT,
            c"rbd",
            c"mirror_image_list",
            &input,
        ) {
            Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => return Ok(ids),
            Err(error) => return Err(read_errno(error)),
            Ok(reply) => reply,
        };
        let page = decode_mirror_registration_page(&reply, &cursor)?;
        let count = page.len();
        ids.try_reserve(count).map_err(|_| -libc::ENOMEM)?;
        if let Some(last) = page.last() {
            cursor = last.clone();
        }
        ids.extend(page);
        if count < PAGE_SIZE as usize {
            return Ok(ids);
        }
    }
}

#[cfg(feature = "experimental-write")]
fn initialize_mirror_uuid(contexts: &mut RadosContextPair) -> Result<(), c_int> {
    let uuid = super::mirror_image_enable::random_mirror_uuid()?;
    let mut input = Vec::new();
    enc(&uuid, &mut input)?;
    match contexts.class_write_object(MIRROR_OBJECT, c"mirror_uuid_set", &input) {
        0 => Ok(()),
        status => Err(status),
    }
}

#[cfg(feature = "experimental-write")]
fn persist_mirror_mode(contexts: &mut RadosContextPair, mode: u32) -> Result<(), c_int> {
    match contexts.class_write_object(MIRROR_OBJECT, c"mirror_mode_set", &mode.to_le_bytes()) {
        0 => Ok(()),
        status => Err(status),
    }
}

#[cfg(feature = "experimental-write")]
fn mirror_registration_enabled(contexts: &RadosContextPair, id: &[u8]) -> Result<bool, c_int> {
    Ok(super::mirror_image_enable::get_mirror_record(contexts, id)?
        .is_some_and(|record| record.state == STATE_ENABLED))
}

#[cfg(feature = "experimental-write")]
fn disable_registered_image(io: *mut c_void, id: &[u8]) -> Result<(), c_int> {
    let id = CString::new(id).map_err(|_| -libc::EIO)?;
    let mut image = ptr::null_mut();
    let status = unsafe { super::write::rbd_open_by_id(io, id.as_ptr(), &mut image, ptr::null()) };
    if status != 0 {
        return Err(status);
    }
    let status = unsafe { super::mirror_image_enable::rbd_mirror_image_disable(image, false) };
    let close = unsafe { super::rbd_close(image) };
    if status != 0 {
        Err(status)
    } else if close != 0 {
        Err(close)
    } else {
        Ok(())
    }
}

#[cfg(feature = "experimental-write")]
fn decode_pool_image_features(reply: &[u8]) -> Result<u64, c_int> {
    if reply.len() != 16 {
        return Err(-libc::EIO);
    }
    let mut features = [0u8; 8];
    features.copy_from_slice(&reply[..8]);
    Ok(u64::from_le_bytes(features))
}

/// One image's header features, read by ID with the read-only flag set. Every
/// error (also the `-ENOENT` of a dangling directory entry) is returned.
#[cfg(feature = "experimental-write")]
pub(super) fn image_features_for_pool_mode(
    contexts: &RadosContextPair,
    id: &[u8],
) -> Result<u64, c_int> {
    let object = head_object_name(id).map_err(|_| -libc::EIO)?;
    let mut input = opwire::NOSNAP.to_le_bytes().to_vec();
    input.push(0);
    let reply = contexts
        .read_class_object_in(&object, c"rbd", c"get_features", &input)
        .map_err(read_errno)?;
    decode_pool_image_features(&reply)
}

/// One image of a target-POOL walk: the ioctx namespace's v2 directory is
/// visited in NAME order, trash entries and other namespaces are not part of
/// it (`mirror-mode-lifecycle.md` "Target POOL: which images").
#[cfg(feature = "experimental-write")]
trait PoolImageWalk {
    /// The opened image `enable_journal` runs on.
    type Handle;

    /// The directory's image IDs in ascending NAME order.
    fn images_by_name(&mut self) -> Result<Vec<Vec<u8>>, c_int>;
    /// The image's header features (read-only).
    fn image_features(&mut self, id: &[u8]) -> Result<u64, c_int>;
    /// Open the image by ID read-write with the parent opened normally.
    fn open_writable(&mut self, id: &[u8]) -> Result<Self::Handle, c_int>;
    /// Public journal enable with `relax=true`.
    fn enable_journal(&mut self, handle: &Self::Handle) -> c_int;
    /// Close the handle opened by `open_writable`.
    fn close(&mut self, handle: Self::Handle) -> c_int;
}

/// Target POOL: enable JOURNAL mirroring on every JOURNALING image in NAME
/// order. A feature-read, open, enable or close error aborts the walk and is
/// returned (an enable error wins over the close error of the same image), so
/// the pool stays IMAGE and the images visited before stay enabled.
#[cfg(feature = "experimental-write")]
fn walk_pool_images(walk: &mut impl PoolImageWalk) -> Result<(), c_int> {
    for id in walk.images_by_name()? {
        if walk.image_features(&id)? & FEATURE_JOURNALING == 0 {
            continue;
        }
        let handle = walk.open_writable(&id)?;
        let enabled = walk.enable_journal(&handle);
        let close = walk.close(handle);
        if enabled != 0 {
            return Err(enabled);
        }
        if close != 0 {
            return Err(close);
        }
    }
    Ok(())
}

#[cfg(feature = "experimental-write")]
struct RadosPoolImageWalk<'a> {
    io: *mut c_void,
    contexts: &'a RadosContextPair,
}

#[cfg(feature = "experimental-write")]
impl PoolImageWalk for RadosPoolImageWalk<'_> {
    type Handle = *mut c_void;

    fn images_by_name(&mut self) -> Result<Vec<Vec<u8>>, c_int> {
        Ok(self
            .contexts
            .list_images()?
            .into_iter()
            .map(|(_, id)| id)
            .collect())
    }
    fn image_features(&mut self, id: &[u8]) -> Result<u64, c_int> {
        image_features_for_pool_mode(self.contexts, id)
    }
    fn open_writable(&mut self, id: &[u8]) -> Result<*mut c_void, c_int> {
        let id = CString::new(id).map_err(|_| -libc::EIO)?;
        let mut image = ptr::null_mut();
        let status =
            unsafe { super::write::rbd_open_by_id(self.io, id.as_ptr(), &mut image, ptr::null()) };
        if status != 0 {
            return Err(status);
        }
        Ok(image)
    }
    fn enable_journal(&mut self, handle: &*mut c_void) -> c_int {
        super::mirror_image_enable::enable_pool_journal_image(*handle)
    }
    fn close(&mut self, handle: *mut c_void) -> c_int {
        unsafe { super::rbd_close(handle) }
    }
}

#[cfg(feature = "experimental-write")]
fn enable_pool_images(io: *mut c_void, contexts: &RadosContextPair) -> Result<(), c_int> {
    walk_pool_images(&mut RadosPoolImageWalk { io, contexts })
}

/// Operations needed by a pool-mode transition. The caller performs the
/// public peer and namespace preflight before entering this state machine.
#[cfg(feature = "experimental-write")]
trait MirrorModeTransition {
    fn initialize_uuid(&mut self) -> Result<(), c_int>;
    fn set_mode(&mut self, mode: u32) -> Result<(), c_int>;
    fn notify_mode(&mut self, mode: u32);
    fn enable_pool_images(&mut self) -> Result<(), c_int>;
    fn registrations(&mut self) -> Result<Vec<Vec<u8>>, c_int>;
    fn image_enabled(&mut self, id: &[u8]) -> Result<bool, c_int>;
    fn disable_image(&mut self, id: &[u8]) -> Result<(), c_int>;
}

#[cfg(feature = "experimental-write")]
fn transition_mirror_mode(
    backend: &mut impl MirrorModeTransition,
    current: u32,
    target: u32,
) -> Result<(), c_int> {
    if current == target {
        return Ok(());
    }
    if current == MODE_DISABLED {
        backend.initialize_uuid()?;
    }
    if current != MODE_IMAGE {
        backend.set_mode(MODE_IMAGE)?;
        backend.notify_mode(MODE_IMAGE);
    }
    if target == MODE_IMAGE {
        return Ok(());
    }
    if target == MODE_POOL {
        backend.enable_pool_images()?;
    } else {
        let mut pending = backend.registrations()?;
        if current == MODE_IMAGE {
            for id in &pending {
                if backend.image_enabled(id)? {
                    return Err(-libc::EINVAL);
                }
            }
        } else {
            while !pending.is_empty() {
                let mut remaining = Vec::new();
                let mut completed = Vec::new();
                let mut retry_after_busy = false;
                for id in pending {
                    match backend.disable_image(&id) {
                        Ok(()) => {
                            retry_after_busy |= !remaining.is_empty();
                            completed.push(id);
                        }
                        Err(status) if status == -libc::EBUSY => remaining.push(id),
                        Err(status) => return Err(status),
                    }
                }
                if !remaining.is_empty() && !retry_after_busy {
                    return Err(-libc::EBUSY);
                }
                pending = if remaining.is_empty() {
                    remaining
                } else {
                    let next = backend.registrations()?;
                    if completed.iter().all(|id| next.contains(id)) {
                        return Err(-libc::EBUSY);
                    }
                    next
                };
            }
        }
    }
    backend.set_mode(target)?;
    backend.notify_mode(target);
    Ok(())
}

#[cfg(feature = "experimental-write")]
struct RadosMirrorModeTransition<'a> {
    io: *mut c_void,
    contexts: &'a mut RadosContextPair,
}

#[cfg(feature = "experimental-write")]
fn mirror_mode_notification(mode: u32) -> [u8; 14] {
    let mut payload = [1, 1, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    payload[10..].copy_from_slice(&mode.to_le_bytes());
    payload
}

#[cfg(feature = "experimental-write")]
impl MirrorModeTransition for RadosMirrorModeTransition<'_> {
    fn initialize_uuid(&mut self) -> Result<(), c_int> {
        initialize_mirror_uuid(self.contexts)
    }
    fn set_mode(&mut self, mode: u32) -> Result<(), c_int> {
        persist_mirror_mode(self.contexts, mode)
    }
    fn notify_mode(&mut self, mode: u32) {
        let payload = mirror_mode_notification(mode);
        let status = self
            .contexts
            .notify_metadata_object(MIRROR_OBJECT, &payload, 5000);
        if status < 0 {
            diag!("WARNING RBD mirror mode notification failed ({status})");
        }
    }
    fn enable_pool_images(&mut self) -> Result<(), c_int> {
        enable_pool_images(self.io, self.contexts)
    }
    fn registrations(&mut self) -> Result<Vec<Vec<u8>>, c_int> {
        list_mirror_registrations(self.contexts)
    }
    fn image_enabled(&mut self, id: &[u8]) -> Result<bool, c_int> {
        mirror_registration_enabled(self.contexts, id)
    }
    fn disable_image(&mut self, id: &[u8]) -> Result<(), c_int> {
        disable_registered_image(self.io, id)
    }
}

/// Decode a class string reply and copy it out with the buffer contract.
fn copy_string_out(reply: &[u8], out: *mut c_char, size: *mut usize) -> c_int {
    let mut rest = reply;
    let value = match dec(&mut rest) {
        Ok(value) => value,
        Err(status) => return status,
    };
    if !rest.is_empty() {
        return -libc::EIO;
    }
    copy_bytes_out(&value, out, size)
}

/// Read the pool's mirror mode.
///
/// # Safety
/// `io` is a live ioctx and a non-null `mode` is writable for one `int`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_mode_get(io: *mut c_void, mode: *mut c_int) -> c_int {
    if io.is_null() || mode.is_null() {
        return -libc::EINVAL;
    }
    let contexts = match open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let value = match read_mirror_mode(&contexts) {
        Ok(value) => value,
        Err(status) => return status,
    };
    unsafe { *mode = value as c_int };
    0
}

/// Set the pool's mirror mode.
///
/// # Safety
/// `io` is a live ioctx.
#[cfg(feature = "experimental-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_mode_set(io: *mut c_void, mode: c_int) -> c_int {
    if io.is_null() {
        return -libc::EINVAL;
    }
    let value = u32::try_from(mode).unwrap_or(u32::MAX);
    let known = matches!(
        value,
        MODE_DISABLED | MODE_IMAGE | MODE_POOL | MODE_INIT_ONLY
    );
    if !known {
        return -libc::EINVAL;
    }
    let mut contexts = match open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    if value == MODE_INIT_ONLY && !contexts.metadata_location().1.is_empty() {
        return -libc::EINVAL;
    }
    if value == MODE_DISABLED {
        let peers = match read_peer_records(&contexts) {
            Ok(peers) => peers,
            Err(status) => return status,
        };
        if !peers.is_empty() {
            return -libc::EBUSY;
        }
    }
    let current = match read_mirror_mode(&contexts) {
        Ok(current) => current,
        Err(status) => return status,
    };
    if current == value {
        return 0;
    }

    let mut backend = RadosMirrorModeTransition {
        io,
        contexts: &mut contexts,
    };
    transition_mirror_mode(&mut backend, current, value).map_or_else(|status| status, |_| 0)
}

/// Read the pool's mirror UUID.
///
/// # Safety
/// `io` is a live ioctx; a non-null `uuid` is writable for `*size` bytes and
/// `size` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_uuid_get(
    io: *mut c_void,
    uuid: *mut c_char,
    size: *mut usize,
) -> c_int {
    if io.is_null() || size.is_null() {
        return -libc::EINVAL;
    }
    let contexts = match open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    // The pinned UUID request always reads the default namespace, even when
    // the caller selected a non-default namespace.
    let pool = contexts.metadata_location().0;
    let default_contexts = match contexts.for_pool_namespace(pool, b"") {
        Ok(contexts) => contexts,
        Err(error) => return context_errno(error),
    };
    let reply =
        match default_contexts.read_class_object_in(MIRROR_OBJECT, c"rbd", c"mirror_uuid_get", &[])
        {
            Ok(reply) if reply.is_empty() => return -libc::ENOENT,
            Ok(reply) => reply,
            Err(error) => return read_errno(error),
        };
    copy_string_out(&reply, uuid, size)
}

/// Read the pool's mirror remote namespace.
///
/// # Safety
/// `io` is a live ioctx; a non-null `namespace` is writable for `*size` bytes
/// and `size` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_remote_namespace_get(
    io: *mut c_void,
    namespace: *mut c_char,
    size: *mut usize,
) -> c_int {
    if io.is_null() || size.is_null() {
        return -libc::EINVAL;
    }
    let contexts = match open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let reply = match contexts.read_class_object_in(
        MIRROR_OBJECT,
        c"rbd",
        c"mirror_remote_namespace_get",
        &[],
    ) {
        Ok(reply) if reply.is_empty() => {
            let fallback = contexts.metadata_location().1;
            return copy_bytes_out(fallback, namespace, size);
        }
        Ok(reply) => reply,
        Err(ClassReadError::Remote(status))
            if status == -libc::ENOENT || status == -libc::EOPNOTSUPP =>
        {
            // With no explicit remote namespace, the selected namespace is
            // mirrored to the same namespace on the remote cluster.
            let fallback = contexts.metadata_location().1;
            return copy_bytes_out(fallback, namespace, size);
        }
        Err(error) => return read_errno(error),
    };
    copy_string_out(&reply, namespace, size)
}

/// Set the pool's mirror remote namespace.
///
/// # Safety
/// `io` is a live ioctx and `namespace` is NUL-terminated.
#[cfg(feature = "experimental-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_remote_namespace_set(
    io: *mut c_void,
    namespace: *const c_char,
) -> c_int {
    if io.is_null() || namespace.is_null() {
        return -libc::EINVAL;
    }
    let namespace_bytes = unsafe { CStr::from_ptr(namespace) }.to_bytes();
    let mut contexts = match open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let mut input = Vec::new();
    if let Err(status) = enc(namespace_bytes, &mut input) {
        return status;
    }
    contexts.class_write_object(MIRROR_OBJECT, c"mirror_remote_namespace_set", &input)
}

/// List the pool's registered mirror peers.
///
/// # Safety
/// `io` is a live ioctx; a non-null `peers` is writable for `*max_peers` slots
/// and `max_peers` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_peer_list(
    io: *mut c_void,
    peers: *mut RbdMirrorPeer,
    max_peers: *mut c_int,
) -> c_int {
    if io.is_null() || max_peers.is_null() {
        return -libc::EINVAL;
    }
    let contexts = match open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let records = match read_peer_records(&contexts) {
        Ok(records) => records,
        Err(status) => return status,
    };
    if peers.is_null() && !records.is_empty() {
        return -libc::EINVAL;
    }
    let count = match c_int::try_from(records.len()) {
        Ok(count) => count,
        Err(_) => return -libc::EOVERFLOW,
    };
    if unsafe { *max_peers } < count {
        unsafe { *max_peers = count };
        return -libc::ERANGE;
    }
    let mut output = Vec::new();
    if output.try_reserve_exact(records.len()).is_err() {
        return -libc::ENOMEM;
    }
    for record in &records {
        let uuid_c = match c_string(&record.uuid) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let site_c = match c_string(&record.site_name) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let client_c = match c_string(&record.client_name) {
            Ok(value) => value,
            Err(status) => return status,
        };
        output.push((uuid_c, site_c, client_c));
    }
    for (slot, (uuid_c, site_c, client_c)) in output.into_iter().enumerate() {
        let target = unsafe { peers.add(slot) };
        unsafe {
            (*target).uuid = uuid_c.into_raw();
            (*target).cluster_name = site_c.into_raw();
            (*target).client_name = client_c.into_raw();
        }
    }
    unsafe { *max_peers = count };
    0
}

/// Free the strings allocated by `rbd_mirror_peer_list`.
///
/// # Safety
/// `peers` is a live array of `len` slots from `rbd_mirror_peer_list`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_peer_list_cleanup(peers: *mut RbdMirrorPeer, len: c_int) {
    if len < 0 || peers.is_null() {
        return;
    }
    for slot in 0..len as usize {
        let target = unsafe { peers.add(slot) };
        unsafe {
            if !(*target).uuid.is_null() {
                let _ = CString::from_raw((*target).uuid);
            }
            if !(*target).cluster_name.is_null() {
                let _ = CString::from_raw((*target).cluster_name);
            }
            if !(*target).client_name.is_null() {
                let _ = CString::from_raw((*target).client_name);
            }
        }
    }
}

/// Pinned Linux LP64 layout of the public `rbd_mirror_peer_site_t` struct.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RbdMirrorPeerSite {
    pub uuid: *mut c_char,
    pub direction: c_int,
    pub site_name: *mut c_char,
    pub mirror_uuid: *mut c_char,
    pub client_name: *mut c_char,
    pub last_seen: i64,
}

/// List the pool's registered mirror peers with their site attributes.
///
/// # Safety
/// `io` is a live ioctx; a non-null `peers` is writable for `*max_peers` slots
/// and `max_peers` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_peer_site_list(
    io: *mut c_void,
    peers: *mut RbdMirrorPeerSite,
    max_peers: *mut c_int,
) -> c_int {
    if io.is_null() || max_peers.is_null() {
        return -libc::EINVAL;
    }
    let contexts = match open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let records = match read_peer_records(&contexts) {
        Ok(records) => records,
        Err(status) => return status,
    };
    if peers.is_null() && !records.is_empty() {
        return -libc::EINVAL;
    }
    let count = match c_int::try_from(records.len()) {
        Ok(count) => count,
        Err(_) => return -libc::EOVERFLOW,
    };
    if unsafe { *max_peers } < count {
        unsafe { *max_peers = count };
        return -libc::ERANGE;
    }
    let mut output = Vec::new();
    if output.try_reserve_exact(records.len()).is_err() {
        return -libc::ENOMEM;
    }
    for record in &records {
        let uuid_c = match c_string(&record.uuid) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let site_c = match c_string(&record.site_name) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let mirror_c = match c_string(&record.mirror_uuid) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let client_c = match c_string(&record.client_name) {
            Ok(value) => value,
            Err(status) => return status,
        };
        output.push((uuid_c, site_c, mirror_c, client_c));
    }
    for (slot, (uuid_c, site_c, mirror_c, client_c)) in output.into_iter().enumerate() {
        let record = &records[slot];
        let target = unsafe { peers.add(slot) };
        unsafe {
            (*target).uuid = uuid_c.into_raw();
            (*target).direction = record.direction as c_int;
            (*target).site_name = site_c.into_raw();
            (*target).mirror_uuid = mirror_c.into_raw();
            (*target).client_name = client_c.into_raw();
            (*target).last_seen = record.last_seen_sec as i64;
        }
    }
    unsafe { *max_peers = count };
    0
}

/// Free the strings allocated by `rbd_mirror_peer_site_list`.
///
/// # Safety
/// `peers` is a live array of `len` slots from `rbd_mirror_peer_site_list`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_peer_site_list_cleanup(
    peers: *mut RbdMirrorPeerSite,
    len: c_int,
) {
    if len < 0 || peers.is_null() {
        return;
    }
    for slot in 0..len as usize {
        let target = unsafe { peers.add(slot) };
        unsafe {
            if !(*target).uuid.is_null() {
                let _ = CString::from_raw((*target).uuid);
            }
            if !(*target).site_name.is_null() {
                let _ = CString::from_raw((*target).site_name);
            }
            if !(*target).mirror_uuid.is_null() {
                let _ = CString::from_raw((*target).mirror_uuid);
            }
            if !(*target).client_name.is_null() {
                let _ = CString::from_raw((*target).client_name);
            }
        }
    }
}

/// Pinned mirror peer direction values (`MirrorPeerDirection`).
pub(crate) const DIR_RX: u8 = 0;
#[cfg(feature = "experimental-write")]
const DIR_TX: u8 = 1;
pub(crate) const DIR_RX_TX: u8 = 2;

/// Generate a 36-character UUID-v4 string from the system random source.
#[cfg(feature = "experimental-write")]
fn random_mirror_peer_uuid() -> Result<String, c_int> {
    use std::io::Read;
    let mut bytes = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut bytes))
        .map_err(|_| -libc::EIO)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    ))
}

/// Copy a generated UUID into the caller buffer with the pinned `strncpy`
/// contract: up to `max` bytes, NUL-padded, last byte forced NUL.
#[cfg(feature = "experimental-write")]
fn copy_uuid_out(uuid: &str, out: *mut c_char, max: usize) {
    let bytes = uuid.as_bytes();
    for index in 0..max {
        let value = bytes.get(index).copied().unwrap_or(0) as c_char;
        unsafe { out.add(index).write(value) };
    }
}

/// The pinned default cluster name of a Ceph instance.
#[cfg(feature = "experimental-write")]
const DEFAULT_CLUSTER_NAME: &[u8] = b"ceph";

/// Whether `site` names the local cluster: the instance's `cluster_name`
/// configuration, the pinned default "ceph" when the provider has no value.
#[cfg(feature = "experimental-write")]
fn is_local_cluster_name(configured: Option<&str>, site: &[u8]) -> bool {
    configured.map_or(DEFAULT_CLUSTER_NAME, str::as_bytes) == site
}

/// Compare a peer's site name with the local cluster name. Stock refuses a
/// peer that points at the local cluster with `-EINVAL` before it registers
/// it: rbd-mirror would replay the pool onto itself.
#[cfg(feature = "experimental-write")]
fn peer_site_is_local(contexts: &RadosContextPair, site: &[u8]) -> Result<bool, c_int> {
    match super::local_config_value(contexts, c"cluster_name") {
        Ok(name) => Ok(is_local_cluster_name(Some(&name), site)),
        // librados always defines `cluster_name`; a provider without the key
        // reports the pinned default.
        Err(status) if status == -libc::ENOSYS => Ok(is_local_cluster_name(None, site)),
        Err(status) => Err(status),
    }
}

/// Register a new mirror peer, returning the generated peer UUID.
///
/// # Safety
/// `io` is a live ioctx; when `uuid_max_length` is at least 37, `uuid` is
/// writable for that many bytes; `site_name` and `client_name` are
/// NUL-terminated.
#[cfg(feature = "experimental-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_peer_site_add(
    io: *mut c_void,
    uuid: *mut c_char,
    uuid_max_length: usize,
    direction: c_int,
    site_name: *const c_char,
    client_name: *const c_char,
) -> c_int {
    if uuid_max_length < 37 {
        return -libc::E2BIG;
    }
    // The uuid out-pointer is validated up front: a caller that passes null
    // must not end up with a registered peer whose UUID it never learns.
    if io.is_null() || uuid.is_null() || site_name.is_null() || client_name.is_null() {
        return -libc::EINVAL;
    }
    let direction_value = u8::try_from(direction).unwrap_or(u8::MAX);
    if direction_value == DIR_TX {
        return -libc::EINVAL;
    }
    let site = unsafe { CStr::from_ptr(site_name) }.to_bytes();
    let client = unsafe { CStr::from_ptr(client_name) }.to_bytes();
    let mut contexts = match open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    match peer_site_is_local(&contexts, site) {
        Ok(false) => {}
        Ok(true) => return -libc::EINVAL,
        Err(status) => return status,
    }
    let mut peer_uuid;
    loop {
        let generated = match random_mirror_peer_uuid() {
            Ok(generated) => generated,
            Err(status) => return status,
        };
        peer_uuid = generated;
        let mut input = Vec::new();
        if let Err(status) = enc_mirror_peer(
            &mut input,
            peer_uuid.as_bytes(),
            direction_value,
            site,
            client,
            &[],
            (0, 0),
        ) {
            return status;
        }
        let status = contexts.class_write_object(MIRROR_OBJECT, c"mirror_peer_add", &input);
        if status == 0 {
            break;
        }
        if status != -libc::ESTALE {
            return status;
        }
    }
    copy_uuid_out(&peer_uuid, uuid, uuid_max_length);
    0
}

/// Unregister a mirror peer.
///
/// # Safety
/// `io` is a live ioctx and `uuid` is NUL-terminated.
#[cfg(feature = "experimental-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_peer_site_remove(
    io: *mut c_void,
    uuid: *const c_char,
) -> c_int {
    if io.is_null() || uuid.is_null() {
        return -libc::EINVAL;
    }
    let peer_uuid = unsafe { CStr::from_ptr(uuid) }.to_bytes();
    let mut contexts = match open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let mut input = Vec::new();
    if let Err(status) = enc(peer_uuid, &mut input) {
        return status;
    }
    let status = contexts.class_write_object(MIRROR_OBJECT, c"mirror_peer_remove", &input);
    if status != 0 {
        return status;
    }
    // Stock also drops the peer's connectivity attributes from the monitor
    // config-key store (`rbd/mirror/peer/<pool>/<uuid>`); an absent key is
    // success.
    let mon = match unsafe { crate::rados_context::MonCommand::from_ioctx(io) } {
        Ok(mon) => mon,
        Err(status) => return status,
    };
    let status = remove_peer_attributes(&mut RadosPeerConfigKey { mon }, peer_uuid);
    if status != 0 {
        return status;
    }
    // The removal continues on the pool's images in every namespace: the peer
    // leaves every mirror snapshot that carries it, and a snapshot left
    // without peers while a newer mirror snapshot exists is removed.
    let (pool, _) = contexts.metadata_location();
    let mut walk = RadosPeerUnlink {
        contexts: &contexts,
        pool,
        current: None,
    };
    unlink_removed_peer(&mut walk, peer_uuid)
}

/// The monitor config-key step of the peer removal. The unit test drives this
/// seam; [`RadosPeerConfigKey`] is the real provider.
#[cfg(feature = "experimental-write")]
pub(super) trait PeerConfigKey {
    /// The ioctx's pool id, part of the attribute key.
    fn pool(&self) -> i64;
    /// Remove one monitor config key; an absent key is `-ENOENT`.
    fn remove_key(&mut self, key: &str) -> c_int;
}

/// Remove the peer's attribute key. An absent key is success: the attributes
/// are optional, so a peer without them removes cleanly.
#[cfg(feature = "experimental-write")]
pub(super) fn remove_peer_attributes(key_io: &mut impl PeerConfigKey, peer: &[u8]) -> c_int {
    let key = super::mirror_peer_attrs::peer_config_key(key_io.pool(), peer);
    match key_io.remove_key(&key) {
        status if status == -libc::ENOENT => 0,
        status => status,
    }
}

/// The real config-key provider: the provider's monitor command path.
#[cfg(feature = "experimental-write")]
struct RadosPeerConfigKey {
    mon: crate::rados_context::MonCommand,
}

#[cfg(feature = "experimental-write")]
impl PeerConfigKey for RadosPeerConfigKey {
    fn pool(&self) -> i64 {
        self.mon.pool_id().expect("from_ioctx binds a pool")
    }

    fn remove_key(&mut self, key: &str) -> c_int {
        // An empty value removes the key.
        self.mon.config_key_set(key, "")
    }
}

/// The per-image steps of the peer unlink after the class transition, over
/// every namespace of the pool. The unit test drives this seam;
/// [`RadosPeerUnlink`] is the real provider.
#[cfg(feature = "experimental-write")]
pub(super) trait PeerUnlinkWalk {
    /// The pool's namespaces, the default namespace (empty) first.
    fn namespaces(&mut self) -> Result<Vec<Vec<u8>>, c_int>;
    /// The image IDs of one namespace, ascending by name.
    fn images(&mut self, pool_namespace: &[u8]) -> Result<Vec<Vec<u8>>, c_int>;
    /// The image's snapshots, newest first.
    fn snapshots(
        &mut self,
        pool_namespace: &[u8],
        image_id: &[u8],
    ) -> Result<Vec<SnapEntry>, c_int>;
    /// Unlink one peer from one mirror snapshot (`-ENOENT` when it is gone).
    fn unlink_peer(
        &mut self,
        pool_namespace: &[u8],
        image_id: &[u8],
        snapshot_id: u64,
        peer: &[u8],
    ) -> c_int;
    /// Remove one mirror snapshot that lost its last peer.
    fn retire_snapshot(
        &mut self,
        pool_namespace: &[u8],
        image_id: &[u8],
        namespace: &SnapshotNamespace,
        name: &[u8],
    ) -> c_int;
}

/// Unlink `peer` from one image's mirror snapshots, oldest first. A snapshot
/// that carries only this peer is removed when a newer mirror snapshot exists
/// (the peer leaves with it); otherwise the peer is unlinked and the snapshot
/// stays peerless.
#[cfg(feature = "experimental-write")]
fn unlink_peer_from_image(
    walk: &mut impl PeerUnlinkWalk,
    pool_namespace: &[u8],
    image_id: &[u8],
    peer: &[u8],
) -> c_int {
    loop {
        let snapshots = match walk.snapshots(pool_namespace, image_id) {
            Ok(snapshots) => snapshots,
            Err(status) => return status,
        };
        let Some((snapshot_id, namespace, name)) = snapshots
            .iter()
            .rev()
            .find(|(_, namespace, _)| mirror_carries_peer(namespace, peer))
            .map(|(snapshot_id, namespace, name)| (*snapshot_id, namespace.clone(), name.clone()))
        else {
            return 0;
        };
        let SnapshotNamespace::Mirror { peer_uuids, .. } = &namespace else {
            return 0;
        };
        let have_newer = snapshots.iter().any(|(id, namespace, _)| {
            *id > snapshot_id && matches!(namespace, SnapshotNamespace::Mirror { .. })
        });
        if peer_uuids.len() == 1 && have_newer {
            match walk.retire_snapshot(pool_namespace, image_id, &namespace, &name) {
                0 => continue,
                status => return status,
            }
        }
        match walk.unlink_peer(pool_namespace, image_id, snapshot_id, peer) {
            status if status == 0 || status == -libc::ENOENT => {}
            status => return status,
        }
    }
}

/// Whether `namespace` is a mirror snapshot that carries `peer`.
#[cfg(feature = "experimental-write")]
fn mirror_carries_peer(namespace: &SnapshotNamespace, peer: &[u8]) -> bool {
    matches!(
        namespace,
        SnapshotNamespace::Mirror { peer_uuids, .. }
            if peer_uuids.iter().any(|carried| carried.as_slice() == peer)
    )
}

/// The peer unlink over the pool's images in every namespace. A failing image
/// is diagnosed and the walk continues, like the unlink maintenance after a
/// primary mirror snapshot.
#[cfg(feature = "experimental-write")]
fn unlink_removed_peer(walk: &mut impl PeerUnlinkWalk, peer: &[u8]) -> c_int {
    let namespaces = match walk.namespaces() {
        Ok(namespaces) => namespaces,
        Err(status) => return status,
    };
    for pool_namespace in namespaces {
        let images = match walk.images(&pool_namespace) {
            Ok(images) => images,
            Err(status) => return status,
        };
        for image_id in images {
            let status = unlink_peer_from_image(walk, &pool_namespace, &image_id, peer);
            if status != 0 {
                diag!(
                    "WARNING MIRROR PEER UNLINK namespace={} image={} status={status}",
                    String::from_utf8_lossy(&pool_namespace),
                    String::from_utf8_lossy(&image_id)
                );
            }
        }
    }
    0
}

/// The real peer unlink provider: class reads for the snapshot list, the class
/// unlink and the ordinary snapshot removal, with one ioctx pair per namespace
/// cached across the walk.
#[cfg(feature = "experimental-write")]
struct RadosPeerUnlink<'a> {
    contexts: &'a RadosContextPair,
    pool: i64,
    current: Option<(Vec<u8>, RadosContextPair)>,
}

#[cfg(feature = "experimental-write")]
impl RadosPeerUnlink<'_> {
    /// The ioctx pair of one namespace, reused while the walk stays in it.
    fn contexts_for(&mut self, pool_namespace: &[u8]) -> Result<&RadosContextPair, c_int> {
        let stale = match self.current.as_ref() {
            Some((namespace, _)) => namespace.as_slice() != pool_namespace,
            None => true,
        };
        if stale {
            let pair = self
                .contexts
                .for_pool_namespace(self.pool, pool_namespace)
                .map_err(context_errno)?;
            self.current = Some((pool_namespace.to_vec(), pair));
        }
        Ok(&self.current.as_ref().expect("cached namespace").1)
    }
}

#[cfg(feature = "experimental-write")]
impl PeerUnlinkWalk for RadosPeerUnlink<'_> {
    fn namespaces(&mut self) -> Result<Vec<Vec<u8>>, c_int> {
        let mut namespaces = vec![Vec::new()];
        namespaces.extend(super::namespace::list_pool_namespaces(self.contexts)?);
        Ok(namespaces)
    }

    fn images(&mut self, pool_namespace: &[u8]) -> Result<Vec<Vec<u8>>, c_int> {
        Ok(self
            .contexts_for(pool_namespace)?
            .list_images()?
            .into_iter()
            .map(|(_, image_id)| image_id)
            .collect())
    }

    fn snapshots(
        &mut self,
        pool_namespace: &[u8],
        image_id: &[u8],
    ) -> Result<Vec<SnapEntry>, c_int> {
        super::mirror_image_enable::observe_snapshots(self.contexts_for(pool_namespace)?, image_id)
            .map(|(_, snapshots)| snapshots)
    }

    fn unlink_peer(
        &mut self,
        pool_namespace: &[u8],
        image_id: &[u8],
        snapshot_id: u64,
        peer: &[u8],
    ) -> c_int {
        let contexts = match self.contexts_for(pool_namespace) {
            Ok(contexts) => contexts,
            Err(status) => return status,
        };
        let object = match head_object_name(image_id) {
            Ok(object) => object,
            Err(status) => return status,
        };
        let mut input = snapshot_id.to_le_bytes().to_vec();
        if let Err(status) = enc(peer, &mut input) {
            return status;
        }
        let status = contexts.class_write_exec_op(
            &object,
            c"rbd",
            c"mirror_image_snapshot_unlink_peer",
            &input,
        );
        if status == 0 {
            let notified = contexts.notify_image_update(image_id);
            if notified != 0 && notified != -libc::ENOENT {
                diag!(
                    "WARNING MIRROR PEER UNLINK NOTIFY image={} status={notified}",
                    String::from_utf8_lossy(image_id)
                );
            }
        }
        status
    }

    fn retire_snapshot(
        &mut self,
        pool_namespace: &[u8],
        image_id: &[u8],
        namespace: &SnapshotNamespace,
        name: &[u8],
    ) -> c_int {
        let contexts = match self.contexts_for(pool_namespace) {
            Ok(contexts) => contexts,
            Err(status) => return status,
        };
        let writer_contexts = match contexts.duplicate_metadata_pair() {
            Ok(pair) => pair,
            Err(error) => return context_errno(error),
        };
        let writer =
            match crate::FlatImageWriter::open_parent_snapshot_cleanup(writer_contexts, image_id) {
                Ok(writer) => writer,
                Err(refusal) => return refusal.errno(),
            };
        let writer = std::sync::Mutex::new(writer);
        match crate::snapshot_remove::remove(
            &writer,
            crate::snapshot_remove::Target::NamespaceName(name, namespace),
        ) {
            Ok(update) => update.finish(|| contexts.notify_image_update(image_id)),
            Err(status) => status,
        }
    }
}

/// Update the client name of a registered mirror peer.
///
/// # Safety
/// `io` is a live ioctx and `uuid` and `client_name` are NUL-terminated.
#[cfg(feature = "experimental-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_peer_site_set_client_name(
    io: *mut c_void,
    uuid: *const c_char,
    client_name: *const c_char,
) -> c_int {
    if io.is_null() || uuid.is_null() || client_name.is_null() {
        return -libc::EINVAL;
    }
    let peer_uuid = unsafe { CStr::from_ptr(uuid) }.to_bytes();
    let client = unsafe { CStr::from_ptr(client_name) }.to_bytes();
    let mut contexts = match open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let mut input = Vec::new();
    if let Err(status) = enc(peer_uuid, &mut input) {
        return status;
    }
    if let Err(status) = enc(client, &mut input) {
        return status;
    }
    contexts.class_write_object(MIRROR_OBJECT, c"mirror_peer_set_client", &input)
}

/// Update the site name of a registered mirror peer.
///
/// # Safety
/// `io` is a live ioctx and `uuid` and `site_name` are NUL-terminated.
#[cfg(feature = "experimental-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_peer_site_set_name(
    io: *mut c_void,
    uuid: *const c_char,
    site_name: *const c_char,
) -> c_int {
    if io.is_null() || uuid.is_null() || site_name.is_null() {
        return -libc::EINVAL;
    }
    let peer_uuid = unsafe { CStr::from_ptr(uuid) }.to_bytes();
    let site = unsafe { CStr::from_ptr(site_name) }.to_bytes();
    let mut contexts = match open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    match peer_site_is_local(&contexts, site) {
        Ok(false) => {}
        Ok(true) => return -libc::EINVAL,
        Err(status) => return status,
    }
    let mut input = Vec::new();
    if let Err(status) = enc(peer_uuid, &mut input) {
        return status;
    }
    if let Err(status) = enc(site, &mut input) {
        return status;
    }
    contexts.class_write_object(MIRROR_OBJECT, c"mirror_peer_set_cluster", &input)
}

/// Update the direction of a registered mirror peer.
///
/// # Safety
/// `io` is a live ioctx and `uuid` is NUL-terminated.
#[cfg(feature = "experimental-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_peer_site_set_direction(
    io: *mut c_void,
    uuid: *const c_char,
    direction: c_int,
) -> c_int {
    if io.is_null() || uuid.is_null() {
        return -libc::EINVAL;
    }
    let peer_uuid = unsafe { CStr::from_ptr(uuid) }.to_bytes();
    let direction_value = u8::try_from(direction).unwrap_or(u8::MAX);
    let mut contexts = match open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let mut input = Vec::new();
    if let Err(status) = enc(peer_uuid, &mut input) {
        return status;
    }
    input.push(direction_value);
    contexts.class_write_object(MIRROR_OBJECT, c"mirror_peer_set_direction", &input)
}

/// Register a new mirror peer with the `RX_TX` direction (deprecated wrapper).
///
/// # Safety
/// The pointer requirements are those of `rbd_mirror_peer_site_add`.
#[cfg(feature = "experimental-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_peer_add(
    io: *mut c_void,
    uuid: *mut c_char,
    uuid_max_length: usize,
    cluster_name: *const c_char,
    client_name: *const c_char,
) -> c_int {
    unsafe {
        rbd_mirror_peer_site_add(
            io,
            uuid,
            uuid_max_length,
            DIR_RX_TX as c_int,
            cluster_name,
            client_name,
        )
    }
}

/// Unregister a mirror peer (deprecated wrapper).
///
/// # Safety
/// The pointer requirements are those of `rbd_mirror_peer_site_remove`.
#[cfg(feature = "experimental-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_peer_remove(io: *mut c_void, uuid: *const c_char) -> c_int {
    unsafe { rbd_mirror_peer_site_remove(io, uuid) }
}

/// Update the client name of a registered mirror peer (deprecated wrapper).
///
/// # Safety
/// The pointer requirements are those of
/// `rbd_mirror_peer_site_set_client_name`.
#[cfg(feature = "experimental-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_peer_set_client(
    io: *mut c_void,
    uuid: *const c_char,
    client_name: *const c_char,
) -> c_int {
    unsafe { rbd_mirror_peer_site_set_client_name(io, uuid, client_name) }
}

/// Update the site name of a registered mirror peer (deprecated wrapper).
///
/// # Safety
/// The pointer requirements are those of `rbd_mirror_peer_site_set_name`.
#[cfg(feature = "experimental-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_peer_set_cluster(
    io: *mut c_void,
    uuid: *const c_char,
    cluster_name: *const c_char,
) -> c_int {
    unsafe { rbd_mirror_peer_site_set_name(io, uuid, cluster_name) }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A peer site that names the local cluster is refused: the configured name
    /// wins, and without one the pinned default "ceph" applies.
    #[cfg(feature = "experimental-write")]
    #[test]
    fn a_peer_site_naming_the_local_cluster_is_refused() {
        assert!(is_local_cluster_name(Some("ceph"), b"ceph"));
        assert!(is_local_cluster_name(Some("prod"), b"prod"));
        assert!(!is_local_cluster_name(Some("prod"), b"ceph"));
        assert!(!is_local_cluster_name(Some("prod"), b"other"));
        assert!(is_local_cluster_name(None, b"ceph"));
        assert!(!is_local_cluster_name(None, b"prod"));
    }

    /// A fake monitor config-key store for the peer-removal step.
    #[derive(Default)]
    struct FakePeerConfigKey {
        pool: i64,
        removed: Vec<String>,
        status: c_int,
    }

    impl PeerConfigKey for FakePeerConfigKey {
        fn pool(&self) -> i64 {
            self.pool
        }

        fn remove_key(&mut self, key: &str) -> c_int {
            self.removed.push(key.to_owned());
            self.status
        }
    }

    /// The peer removal drops the peer's attribute key and tolerates its
    /// absence; any other monitor error is returned.
    #[test]
    fn peer_remove_drops_the_attribute_key() {
        let mut key_io = FakePeerConfigKey {
            pool: 7,
            ..FakePeerConfigKey::default()
        };
        assert_eq!(remove_peer_attributes(&mut key_io, b"uuid-1"), 0);
        assert_eq!(key_io.removed, ["rbd/mirror/peer/7/uuid-1"]);

        key_io.status = -libc::ENOENT;
        assert_eq!(remove_peer_attributes(&mut key_io, b"uuid-1"), 0);
        key_io.status = -libc::EACCES;
        assert_eq!(
            remove_peer_attributes(&mut key_io, b"uuid-1"),
            -libc::EACCES
        );
    }

    /// One mirror snapshot of the fake walk: id, state, completion and peers.
    fn mirror_snapshot(id: u64, state: u8, peers: &[&[u8]]) -> SnapEntry {
        (
            id,
            SnapshotNamespace::Mirror {
                state,
                complete: true,
                peer_uuids: peers.iter().map(|peer| peer.to_vec()).collect(),
                primary_mirror_uuid: Vec::new(),
                primary_snap_id: 0,
                last_copied_object_number: 0,
                snap_seqs: Vec::new(),
            },
            format!("snap-{id}").into_bytes(),
        )
    }

    /// One fake image: `(namespace, image id, snapshots)`.
    type FakeImage = (Vec<u8>, Vec<u8>, Vec<SnapEntry>);

    /// One recorded unlink: `(namespace, image id, snapshot id, peer)`.
    type FakeUnlink = (Vec<u8>, Vec<u8>, u64, Vec<u8>);

    /// One recorded retirement: `(namespace, image id, snapshot id, name)`.
    type FakeRetire = (Vec<u8>, Vec<u8>, u64, Vec<u8>);

    /// A fake image set for the peer unlink, per namespace: the snapshots
    /// mutate on unlink and retirement, so the walk terminates like the real
    /// class calls.
    #[derive(Default)]
    struct FakePeerUnlink {
        images: Vec<FakeImage>,
        unlinks: Vec<FakeUnlink>,
        retired: Vec<FakeRetire>,
        unlink_error: c_int,
    }

    impl FakePeerUnlink {
        fn image(namespace: &[u8], image_id: &[u8], snapshots: Vec<SnapEntry>) -> Self {
            Self {
                images: vec![(namespace.to_vec(), image_id.to_vec(), snapshots)],
                ..FakePeerUnlink::default()
            }
        }

        fn snapshots_of(&mut self, pool_namespace: &[u8], image_id: &[u8]) -> &mut Vec<SnapEntry> {
            &mut self
                .images
                .iter_mut()
                .find(|(namespace, image, _)| {
                    namespace.as_slice() == pool_namespace && image.as_slice() == image_id
                })
                .expect("fake image")
                .2
        }
    }

    impl PeerUnlinkWalk for FakePeerUnlink {
        fn namespaces(&mut self) -> Result<Vec<Vec<u8>>, c_int> {
            let mut namespaces: Vec<Vec<u8>> = Vec::new();
            for (namespace, _, _) in &self.images {
                if !namespaces.contains(namespace) {
                    namespaces.push(namespace.clone());
                }
            }
            Ok(namespaces)
        }

        fn images(&mut self, pool_namespace: &[u8]) -> Result<Vec<Vec<u8>>, c_int> {
            Ok(self
                .images
                .iter()
                .filter(|(namespace, _, _)| namespace.as_slice() == pool_namespace)
                .map(|(_, image, _)| image.clone())
                .collect())
        }

        fn snapshots(
            &mut self,
            pool_namespace: &[u8],
            image_id: &[u8],
        ) -> Result<Vec<SnapEntry>, c_int> {
            Ok(self.snapshots_of(pool_namespace, image_id).clone())
        }

        fn unlink_peer(
            &mut self,
            pool_namespace: &[u8],
            image_id: &[u8],
            snapshot_id: u64,
            peer: &[u8],
        ) -> c_int {
            if self.unlink_error != 0 {
                return self.unlink_error;
            }
            self.unlinks.push((
                pool_namespace.to_vec(),
                image_id.to_vec(),
                snapshot_id,
                peer.to_vec(),
            ));
            for (id, namespace, _) in self.snapshots_of(pool_namespace, image_id) {
                if *id == snapshot_id
                    && let SnapshotNamespace::Mirror { peer_uuids, .. } = namespace
                {
                    peer_uuids.retain(|carried| carried.as_slice() != peer);
                }
            }
            0
        }

        fn retire_snapshot(
            &mut self,
            pool_namespace: &[u8],
            image_id: &[u8],
            namespace: &SnapshotNamespace,
            name: &[u8],
        ) -> c_int {
            assert!(matches!(namespace, SnapshotNamespace::Mirror { .. }));
            let snapshots = self.snapshots_of(pool_namespace, image_id);
            let index = snapshots
                .iter()
                .position(|(_, _, snapshot_name)| snapshot_name == name)
                .expect("retired snapshot");
            let (id, _, _) = snapshots.remove(index);
            self.retired.push((
                pool_namespace.to_vec(),
                image_id.to_vec(),
                id,
                name.to_vec(),
            ));
            0
        }
    }

    /// The stock peer removal: the older of two peer-linked primary snapshots
    /// is removed, the newer one loses the peer and stays.
    #[test]
    fn peer_unlink_drops_the_older_peerless_snapshot() {
        let mut walk = FakePeerUnlink::image(
            b"",
            b"image",
            vec![
                mirror_snapshot(3, 0, &[b"peer"]),
                mirror_snapshot(2, 0, &[b"peer"]),
                mirror_snapshot(1, 0, &[b"peer"]),
            ],
        );
        assert_eq!(unlink_removed_peer(&mut walk, b"peer"), 0);
        assert_eq!(
            walk.retired,
            [
                (b"".to_vec(), b"image".to_vec(), 1, b"snap-1".to_vec()),
                (b"".to_vec(), b"image".to_vec(), 2, b"snap-2".to_vec())
            ]
        );
        assert_eq!(
            walk.unlinks,
            [(b"".to_vec(), b"image".to_vec(), 3, b"peer".to_vec())]
        );
        let snapshots = walk.snapshots_of(b"", b"image");
        assert_eq!(snapshots.len(), 1);
        let (id, namespace, _) = &snapshots[0];
        assert_eq!(*id, 3);
        let SnapshotNamespace::Mirror { peer_uuids, .. } = namespace else {
            panic!("mirror snapshot");
        };
        assert!(peer_uuids.is_empty());
    }

    /// A single peer-linked snapshot keeps its place: the peer leaves, the
    /// snapshot stays peerless (no newer mirror snapshot exists).
    #[test]
    fn peer_unlink_keeps_the_only_snapshot() {
        let mut walk =
            FakePeerUnlink::image(b"", b"image", vec![mirror_snapshot(1, 0, &[b"peer"])]);
        assert_eq!(unlink_removed_peer(&mut walk, b"peer"), 0);
        assert!(walk.retired.is_empty());
        assert_eq!(
            walk.unlinks,
            [(b"".to_vec(), b"image".to_vec(), 1, b"peer".to_vec())]
        );
        assert_eq!(walk.snapshots_of(b"", b"image").len(), 1);
    }

    /// A snapshot linked to another peer as well keeps that peer and its
    /// place; the peer-only snapshot beside it is unlinked and kept.
    #[test]
    fn peer_unlink_keeps_a_snapshot_linked_to_another_peer() {
        let mut walk = FakePeerUnlink::image(
            b"",
            b"image",
            vec![
                mirror_snapshot(2, 0, &[b"peer"]),
                mirror_snapshot(1, 0, &[b"peer", b"other"]),
            ],
        );
        assert_eq!(unlink_removed_peer(&mut walk, b"peer"), 0);
        assert!(walk.retired.is_empty());
        assert_eq!(
            walk.unlinks,
            [
                (b"".to_vec(), b"image".to_vec(), 1, b"peer".to_vec()),
                (b"".to_vec(), b"image".to_vec(), 2, b"peer".to_vec())
            ]
        );
        let snapshots = walk.snapshots_of(b"", b"image");
        assert_eq!(snapshots.len(), 2);
        let SnapshotNamespace::Mirror { peer_uuids, .. } = &snapshots[1].1 else {
            panic!("mirror snapshot");
        };
        assert_eq!(peer_uuids, &[b"other".to_vec()]);
    }

    /// A snapshot without the peer is untouched, and a failing image is
    /// diagnosed while the walk continues (the removal itself stays 0).
    #[test]
    fn peer_unlink_skips_other_snapshots_and_continues_after_failures() {
        let mut walk =
            FakePeerUnlink::image(b"", b"image", vec![mirror_snapshot(1, 0, &[b"other"])]);
        assert_eq!(unlink_removed_peer(&mut walk, b"peer"), 0);
        assert!(walk.unlinks.is_empty());
        assert!(walk.retired.is_empty());

        let mut failing =
            FakePeerUnlink::image(b"", b"image", vec![mirror_snapshot(1, 0, &[b"peer"])]);
        failing.unlink_error = -libc::EIO;
        assert_eq!(unlink_removed_peer(&mut failing, b"peer"), 0);
        assert!(
            failing.unlinks.is_empty(),
            "the failed unlink is not recorded"
        );
    }

    /// The walk covers every namespace of the pool: both images lose the peer
    /// and both drop their older snapshot.
    #[test]
    fn peer_unlink_walks_every_namespace() {
        let mut walk = FakePeerUnlink::default();
        for (namespace, image) in [
            (b"".as_slice(), b"default-image".as_slice()),
            (b"ns-a".as_slice(), b"ns-image".as_slice()),
        ] {
            walk.images.push((
                namespace.to_vec(),
                image.to_vec(),
                vec![
                    mirror_snapshot(2, 0, &[b"peer"]),
                    mirror_snapshot(1, 0, &[b"peer"]),
                ],
            ));
        }
        assert_eq!(unlink_removed_peer(&mut walk, b"peer"), 0);
        assert_eq!(
            walk.retired,
            [
                (
                    b"".to_vec(),
                    b"default-image".to_vec(),
                    1,
                    b"snap-1".to_vec()
                ),
                (
                    b"ns-a".to_vec(),
                    b"ns-image".to_vec(),
                    1,
                    b"snap-1".to_vec()
                )
            ]
        );
        assert_eq!(
            walk.unlinks,
            [
                (b"".to_vec(), b"default-image".to_vec(), 2, b"peer".to_vec()),
                (b"ns-a".to_vec(), b"ns-image".to_vec(), 2, b"peer".to_vec())
            ]
        );
    }

    #[test]
    fn mirror_mode_decode_accepts_the_pinned_modes_and_nothing_else() {
        for mode in [MODE_DISABLED, MODE_IMAGE, MODE_POOL, MODE_INIT_ONLY] {
            assert_eq!(decode_mirror_mode(&mode.to_le_bytes()), Ok(mode));
        }
        assert_eq!(decode_mirror_mode(&[]), Err(-libc::EIO));
        assert_eq!(decode_mirror_mode(&[0, 0, 0]), Err(-libc::EIO));
        let mut trailing = MODE_POOL.to_le_bytes().to_vec();
        trailing.push(0);
        assert_eq!(decode_mirror_mode(&trailing), Err(-libc::EIO));
        assert_eq!(decode_mirror_mode(&4u32.to_le_bytes()), Err(-libc::EINVAL));
    }

    #[test]
    fn a_missing_mirroring_object_is_disabled_not_enoent() {
        assert_eq!(
            mirror_mode_from_class_result(Err(ClassReadError::Remote(-libc::ENOENT))),
            Ok(MODE_DISABLED)
        );
        assert_eq!(
            mirror_mode_from_class_result(Ok(MODE_IMAGE.to_le_bytes().to_vec())),
            Ok(MODE_IMAGE)
        );
        assert_eq!(
            mirror_mode_from_class_result(Err(ClassReadError::Remote(-libc::EACCES))),
            Err(-libc::EACCES)
        );
        assert_eq!(
            mirror_mode_from_class_result(Err(ClassReadError::InvalidReply)),
            Err(-libc::EIO)
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn pool_image_feature_reply_requires_both_wire_words() {
        let mut reply = FEATURE_JOURNALING.to_le_bytes().to_vec();
        reply.extend_from_slice(&0u64.to_le_bytes());
        assert_eq!(decode_pool_image_features(&reply), Ok(FEATURE_JOURNALING));
        assert_eq!(decode_pool_image_features(&reply[..8]), Err(-libc::EIO));
        reply.push(0);
        assert_eq!(decode_pool_image_features(&reply), Err(-libc::EIO));
    }

    /// Fake target-POOL provider: directory entries keep their NAME order, so
    /// a walk that re-sorts by ID is visible in `events`.
    #[cfg(feature = "experimental-write")]
    #[derive(Default)]
    struct WalkTestProvider {
        /// Directory entries in NAME order: (name, image ID).
        entries: Vec<(Vec<u8>, Vec<u8>)>,
        /// Header features per image ID; absent = no feature.
        features: Vec<(Vec<u8>, u64)>,
        /// Refused step per image ID: "features", "open", "enable" or "close".
        refusals: Vec<(Vec<u8>, &'static str, c_int)>,
        events: Vec<String>,
    }

    #[cfg(feature = "experimental-write")]
    impl WalkTestProvider {
        fn with_entries(entries: &[(&[u8], &[u8])]) -> Self {
            Self {
                entries: entries
                    .iter()
                    .map(|(name, id)| (name.to_vec(), id.to_vec()))
                    .collect(),
                ..Self::default()
            }
        }

        fn journaling(mut self, ids: &[&[u8]]) -> Self {
            for id in ids {
                self.features.push((id.to_vec(), FEATURE_JOURNALING));
            }
            self
        }

        fn refuse(mut self, id: &[u8], step: &'static str, status: c_int) -> Self {
            self.refusals.push((id.to_vec(), step, status));
            self
        }

        fn refusal(&self, id: &[u8], step: &str) -> Option<c_int> {
            self.refusals
                .iter()
                .find(|(candidate, refused, _)| candidate == id && *refused == step)
                .map(|(_, _, status)| *status)
        }

        fn record(&mut self, step: &str, id: &[u8]) {
            self.events.push(format!(
                "{step}:{}",
                String::from_utf8_lossy(id).into_owned()
            ));
        }

        fn enabled_ids(&self) -> Vec<String> {
            self.events
                .iter()
                .filter_map(|event| event.strip_prefix("enable:").map(str::to_owned))
                .collect()
        }
    }

    #[cfg(feature = "experimental-write")]
    impl PoolImageWalk for WalkTestProvider {
        type Handle = Vec<u8>;

        fn images_by_name(&mut self) -> Result<Vec<Vec<u8>>, c_int> {
            self.events.push("list".into());
            Ok(self.entries.iter().map(|(_, id)| id.clone()).collect())
        }
        fn image_features(&mut self, id: &[u8]) -> Result<u64, c_int> {
            self.record("features", id);
            if let Some(status) = self.refusal(id, "features") {
                return Err(status);
            }
            Ok(self
                .features
                .iter()
                .find(|(candidate, _)| candidate == id)
                .map_or(0, |(_, features)| *features))
        }
        fn open_writable(&mut self, id: &[u8]) -> Result<Vec<u8>, c_int> {
            self.record("open", id);
            match self.refusal(id, "open") {
                Some(status) => Err(status),
                None => Ok(id.to_vec()),
            }
        }
        fn enable_journal(&mut self, handle: &Vec<u8>) -> c_int {
            self.record("enable", handle);
            self.refusal(handle, "enable").unwrap_or(0)
        }
        fn close(&mut self, handle: Vec<u8>) -> c_int {
            self.record("close", &handle);
            self.refusal(&handle, "close").unwrap_or(0)
        }
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn pool_enable_walk_visits_the_directory_in_name_order() {
        // Names and IDs disagree: a walk ordered by ID would enable 1, 2, 3.
        let mut walk =
            WalkTestProvider::with_entries(&[(b"alpha", b"3"), (b"beta", b"1"), (b"gamma", b"2")])
                .journaling(&[b"1", b"2", b"3"]);
        assert_eq!(walk_pool_images(&mut walk), Ok(()));
        assert_eq!(walk.enabled_ids(), ["3", "1", "2"]);
        assert_eq!(
            walk.events,
            [
                "list",
                "features:3",
                "open:3",
                "enable:3",
                "close:3",
                "features:1",
                "open:1",
                "enable:1",
                "close:1",
                "features:2",
                "open:2",
                "enable:2",
                "close:2",
            ]
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn pool_enable_walk_skips_non_journaling_images() {
        let mut walk = WalkTestProvider::with_entries(&[(b"plain", b"1"), (b"journaled", b"2")])
            .journaling(&[b"2"]);
        assert_eq!(walk_pool_images(&mut walk), Ok(()));
        assert_eq!(walk.enabled_ids(), ["2"]);
        assert!(!walk.events.iter().any(|event| event == "open:1"));
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn pool_enable_walk_returns_the_first_error_and_keeps_earlier_images() {
        // A dangling directory entry: the feature read is `-ENOENT`.
        let mut walk = WalkTestProvider::with_entries(&[(b"live", b"1"), (b"dangling", b"2")])
            .journaling(&[b"1"])
            .refuse(b"2", "features", -libc::ENOENT);
        assert_eq!(walk_pool_images(&mut walk), Err(-libc::ENOENT));
        assert_eq!(walk.enabled_ids(), ["1"]);

        // An open error stops the walk before the enable.
        let mut walk = WalkTestProvider::with_entries(&[(b"a", b"1"), (b"b", b"2")])
            .journaling(&[b"1", b"2"])
            .refuse(b"2", "open", -libc::EACCES);
        assert_eq!(walk_pool_images(&mut walk), Err(-libc::EACCES));
        assert_eq!(walk.enabled_ids(), ["1"]);

        // A DEMOTED journal image: the enable reports `-EINVAL`.
        let mut walk = WalkTestProvider::with_entries(&[(b"a", b"1"), (b"b", b"2")])
            .journaling(&[b"1", b"2"])
            .refuse(b"2", "enable", -libc::EINVAL);
        assert_eq!(walk_pool_images(&mut walk), Err(-libc::EINVAL));
        assert_eq!(walk.enabled_ids(), ["1", "2"]);
        assert!(walk.events.iter().any(|event| event == "close:2"));
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn pool_enable_walk_prefers_the_enable_error_over_the_close_error() {
        let mut walk = WalkTestProvider::with_entries(&[(b"a", b"1")])
            .journaling(&[b"1"])
            .refuse(b"1", "enable", -libc::EINVAL)
            .refuse(b"1", "close", -libc::EIO);
        assert_eq!(walk_pool_images(&mut walk), Err(-libc::EINVAL));

        let mut walk = WalkTestProvider::with_entries(&[(b"a", b"1")])
            .journaling(&[b"1"])
            .refuse(b"1", "close", -libc::EIO);
        assert_eq!(walk_pool_images(&mut walk), Err(-libc::EIO));
    }

    #[cfg(feature = "experimental-write")]
    #[derive(Default)]
    struct ModeTestBackend {
        events: Vec<&'static str>,
        images: Vec<Vec<u8>>,
        enabled: bool,
        fail_enable: bool,
        parent_busy: bool,
        always_busy: bool,
        /// The order the walk disabled the registrations in.
        order: Vec<Vec<u8>>,
        /// Per-image disable refusal (a non-primary image is `-EINVAL`).
        refusals: Vec<(Vec<u8>, c_int)>,
        /// Registration-list reads, i.e. the number of passes.
        passes: usize,
    }

    #[cfg(feature = "experimental-write")]
    impl MirrorModeTransition for ModeTestBackend {
        fn initialize_uuid(&mut self) -> Result<(), c_int> {
            self.events.push("uuid");
            Ok(())
        }
        fn set_mode(&mut self, mode: u32) -> Result<(), c_int> {
            self.events.push(match mode {
                MODE_IMAGE => "image",
                MODE_POOL => "pool",
                MODE_DISABLED => "disabled",
                _ => "init",
            });
            Ok(())
        }
        fn notify_mode(&mut self, _: u32) {
            self.events.push("notify");
        }
        fn enable_pool_images(&mut self) -> Result<(), c_int> {
            self.events.push("enable");
            if self.fail_enable {
                Err(-libc::EIO)
            } else {
                Ok(())
            }
        }
        fn registrations(&mut self) -> Result<Vec<Vec<u8>>, c_int> {
            self.passes += 1;
            Ok(self.images.clone())
        }
        fn image_enabled(&mut self, _: &[u8]) -> Result<bool, c_int> {
            Ok(self.enabled)
        }
        fn disable_image(&mut self, id: &[u8]) -> Result<(), c_int> {
            self.order.push(id.to_vec());
            if let Some((_, status)) = self.refusals.iter().find(|(refused, _)| refused == id) {
                return Err(*status);
            }
            if self.always_busy {
                return Err(-libc::EBUSY);
            }
            if self.parent_busy
                && id == b"parent"
                && self.images.iter().any(|id| id.as_slice() == b"child")
            {
                return Err(-libc::EBUSY);
            }
            self.images.retain(|candidate| candidate.as_slice() != id);
            Ok(())
        }
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn transition_preserves_intermediate_mode_and_rejects_enabled_images() {
        let mut backend = ModeTestBackend {
            fail_enable: true,
            ..Default::default()
        };
        assert_eq!(
            transition_mirror_mode(&mut backend, MODE_DISABLED, MODE_POOL),
            Err(-libc::EIO)
        );
        assert_eq!(backend.events, ["uuid", "image", "notify", "enable"]);
        let mut backend = ModeTestBackend {
            enabled: true,
            images: vec![b"id".to_vec()],
            ..Default::default()
        };
        assert_eq!(
            transition_mirror_mode(&mut backend, MODE_IMAGE, MODE_DISABLED),
            Err(-libc::EINVAL)
        );
        assert!(backend.events.is_empty());
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn transition_rechecks_busy_dependencies_only_after_progress() {
        let mut backend = ModeTestBackend {
            images: vec![b"parent".to_vec(), b"child".to_vec()],
            parent_busy: true,
            ..Default::default()
        };
        assert_eq!(
            transition_mirror_mode(&mut backend, MODE_POOL, MODE_DISABLED),
            Ok(())
        );
        assert!(backend.images.is_empty());
        assert_eq!(backend.events, ["image", "notify", "disabled", "notify"]);

        let mut blocked = ModeTestBackend {
            images: vec![b"parent".to_vec()],
            always_busy: true,
            ..Default::default()
        };
        assert_eq!(
            transition_mirror_mode(&mut blocked, MODE_POOL, MODE_DISABLED),
            Err(-libc::EBUSY)
        );
        assert_eq!(blocked.events, ["image", "notify"]);
        assert_eq!(
            blocked.passes, 1,
            "a busy pass without progress is not retried"
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn disable_walk_visits_registrations_in_provider_id_order() {
        let mut backend = ModeTestBackend {
            images: vec![b"1".to_vec(), b"2".to_vec(), b"3".to_vec()],
            ..Default::default()
        };
        assert_eq!(
            transition_mirror_mode(&mut backend, MODE_POOL, MODE_DISABLED),
            Ok(())
        );
        assert_eq!(backend.order, [b"1".to_vec(), b"2".to_vec(), b"3".to_vec()]);
        assert_eq!(backend.passes, 1);
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn a_non_primary_member_error_leaves_the_pool_in_image_mode() {
        let mut backend = ModeTestBackend {
            images: vec![b"1".to_vec(), b"2".to_vec(), b"3".to_vec()],
            refusals: vec![(b"2".to_vec(), -libc::EINVAL)],
            ..Default::default()
        };
        assert_eq!(
            transition_mirror_mode(&mut backend, MODE_POOL, MODE_DISABLED),
            Err(-libc::EINVAL)
        );
        // The error is returned immediately: no third image, no target write,
        // and the pool stays IMAGE with the first image already unregistered.
        assert_eq!(backend.order, [b"1".to_vec(), b"2".to_vec()]);
        assert_eq!(backend.events, ["image", "notify"]);
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn image_to_disabled_leaves_a_disabling_record_alone() {
        // `enabled == false` is a registration that is not ENABLED, e.g. a
        // DISABLING record: it neither blocks nor gets a disable call.
        let mut backend = ModeTestBackend {
            images: vec![b"1".to_vec()],
            ..Default::default()
        };
        assert_eq!(
            transition_mirror_mode(&mut backend, MODE_IMAGE, MODE_DISABLED),
            Ok(())
        );
        assert!(
            backend.order.is_empty(),
            "no disable call for a DISABLING record"
        );
        assert_eq!(backend.events, ["disabled", "notify"]);
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn busy_retry_is_armed_only_by_a_later_success_in_the_same_pass() {
        // Busy before a success: the success arms the retry.
        let mut armed = ModeTestBackend {
            images: vec![b"1".to_vec(), b"2".to_vec()],
            refusals: vec![(b"1".to_vec(), -libc::EBUSY)],
            ..Default::default()
        };
        assert_eq!(
            transition_mirror_mode(&mut armed, MODE_POOL, MODE_DISABLED),
            Err(-libc::EBUSY),
            "the second pass finds only the still-busy image"
        );
        assert_eq!(armed.passes, 2);
        assert_eq!(armed.order, [b"1".to_vec(), b"2".to_vec(), b"1".to_vec()]);

        // A success before the busy does not arm a retry.
        let mut unarmed = ModeTestBackend {
            images: vec![b"1".to_vec(), b"2".to_vec()],
            refusals: vec![(b"2".to_vec(), -libc::EBUSY)],
            ..Default::default()
        };
        assert_eq!(
            transition_mirror_mode(&mut unarmed, MODE_POOL, MODE_DISABLED),
            Err(-libc::EBUSY)
        );
        assert_eq!(unarmed.passes, 1);
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn empty_pool_transitions_cover_every_source_and_target() {
        for current in [MODE_DISABLED, MODE_IMAGE, MODE_POOL, MODE_INIT_ONLY] {
            for target in [MODE_DISABLED, MODE_IMAGE, MODE_POOL, MODE_INIT_ONLY] {
                let mut backend = ModeTestBackend::default();
                assert_eq!(
                    transition_mirror_mode(&mut backend, current, target),
                    Ok(())
                );
                let mut expected = Vec::new();
                if current != target {
                    if current == MODE_DISABLED {
                        expected.push("uuid");
                    }
                    if current != MODE_IMAGE {
                        expected.extend(["image", "notify"]);
                    }
                    if target == MODE_POOL {
                        expected.push("enable");
                    }
                    if target != MODE_IMAGE {
                        expected.push(match target {
                            MODE_DISABLED => "disabled",
                            MODE_POOL => "pool",
                            MODE_INIT_ONLY => "init",
                            _ => unreachable!(),
                        });
                        expected.push("notify");
                    }
                }
                assert_eq!(backend.events, expected, "{current} -> {target}");
            }
        }
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn mode_update_notification_matches_pinned_wire_envelope() {
        assert_eq!(
            mirror_mode_notification(MODE_POOL),
            [1, 1, 8, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0]
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn registration_pages_require_complete_ordered_entries_after_cursor() {
        let mut reply = 2u32.to_le_bytes().to_vec();
        for (id, global) in [(b"b".as_slice(), b"g1".as_slice()), (b"d", b"g2")] {
            enc(id, &mut reply).unwrap();
            enc(global, &mut reply).unwrap();
        }
        assert_eq!(
            decode_mirror_registration_page(&reply, b"a"),
            Ok(vec![b"b".to_vec(), b"d".to_vec()])
        );
        assert_eq!(
            decode_mirror_registration_page(&reply, b"b"),
            Err(-libc::EIO)
        );
        let mut truncated = reply.clone();
        truncated.pop();
        assert_eq!(
            decode_mirror_registration_page(&truncated, b"a"),
            Err(-libc::EIO)
        );
        reply.push(0);
        assert_eq!(
            decode_mirror_registration_page(&reply, b"a"),
            Err(-libc::EIO)
        );

        let mut duplicate = 2u32.to_le_bytes().to_vec();
        for _ in 0..2 {
            enc(b"b", &mut duplicate).unwrap();
            enc(b"g", &mut duplicate).unwrap();
        }
        assert_eq!(
            decode_mirror_registration_page(&duplicate, b"a"),
            Err(-libc::EIO)
        );
        assert_eq!(
            decode_mirror_registration_page(&1025u32.to_le_bytes(), b""),
            Err(-libc::EIO)
        );
    }

    #[test]
    fn mirror_mode_get_rejects_missing_arguments() {
        let mut mode = 0;
        assert_eq!(
            unsafe { rbd_mirror_mode_get(ptr::null_mut(), &mut mode) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_mirror_mode_get(ptr::null_mut(), ptr::null_mut()) },
            -libc::EINVAL
        );
    }

    #[test]
    fn mirror_uuid_get_rejects_missing_arguments() {
        let mut size = 0usize;
        let uuid = ptr::dangling_mut::<c_char>();
        assert_eq!(
            unsafe { rbd_mirror_uuid_get(ptr::null_mut(), uuid, &mut size) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_mirror_uuid_get(ptr::null_mut(), uuid, ptr::null_mut()) },
            -libc::EINVAL
        );
    }

    #[test]
    fn mirror_remote_namespace_get_rejects_missing_arguments() {
        let mut size = 0usize;
        let namespace = ptr::dangling_mut::<c_char>();
        assert_eq!(
            unsafe { rbd_mirror_remote_namespace_get(ptr::null_mut(), namespace, &mut size) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_mirror_remote_namespace_get(ptr::null_mut(), namespace, ptr::null_mut()) },
            -libc::EINVAL
        );
    }

    #[test]
    fn mirror_peer_list_rejects_missing_arguments() {
        let mut max = 0;
        assert_eq!(
            unsafe { rbd_mirror_peer_list(ptr::null_mut(), ptr::null_mut(), &mut max) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_mirror_peer_list(ptr::null_mut(), ptr::null_mut(), ptr::null_mut()) },
            -libc::EINVAL
        );
    }

    #[test]
    fn mirror_peer_site_list_rejects_missing_arguments() {
        let mut max = 0;
        assert_eq!(
            unsafe { rbd_mirror_peer_site_list(ptr::null_mut(), ptr::null_mut(), &mut max) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_mirror_peer_site_list(ptr::null_mut(), ptr::null_mut(), ptr::null_mut()) },
            -libc::EINVAL
        );
    }

    #[test]
    fn mirror_peer_cleanup_exports_have_void_return_abi() {
        let site: () = unsafe { rbd_mirror_peer_site_list_cleanup(ptr::null_mut(), -1) };
        assert_eq!(site, ());
        let peer: () = unsafe { rbd_mirror_peer_list_cleanup(ptr::null_mut(), -1) };
        assert_eq!(peer, ());
    }

    #[test]
    fn absent_peer_reply_decodes_as_empty() {
        let mut rest: &[u8] = &[];
        assert_eq!(dec_peer_records(&mut rest), Ok(Vec::new()));
    }

    #[test]
    fn peer_record_rejects_an_unbounded_count() {
        let encoded = u32::MAX.to_le_bytes();
        let mut rest = encoded.as_slice();
        assert_eq!(dec_peer_records(&mut rest), Err(-libc::EIO));
    }

    #[test]
    fn peer_record_round_trips_through_the_versioned_layout() {
        let mut encoded = Vec::new();
        encoded.extend_from_slice(&1u32.to_le_bytes());
        enc_mirror_peer(
            &mut encoded,
            b"peer-uuid",
            2,
            b"site",
            b"client",
            b"mirror-uuid",
            (100, 200),
        )
        .unwrap();
        let mut rest = encoded.as_slice();
        let records = dec_peer_records(&mut rest).unwrap();
        assert!(rest.is_empty());
        assert_eq!(records.len(), 1);
        let record = &records[0];
        assert_eq!(record.uuid, b"peer-uuid");
        assert_eq!(record.direction, 2);
        assert_eq!(record.site_name, b"site");
        assert_eq!(record.client_name, b"client");
        assert_eq!(record.mirror_uuid, b"mirror-uuid");
        assert_eq!(record.last_seen_sec, 100);
        assert_eq!(record.last_seen_nsec, 200);
    }

    #[test]
    fn peer_record_rejects_a_truncated_body() {
        let mut encoded = Vec::new();
        encoded.extend_from_slice(&1u32.to_le_bytes());
        enc_mirror_peer(
            &mut encoded,
            b"peer-uuid",
            2,
            b"site",
            b"client",
            b"mirror-uuid",
            (100, 200),
        )
        .unwrap();
        encoded.pop();
        let mut rest = encoded.as_slice();
        assert_eq!(dec_peer_records(&mut rest), Err(-libc::EIO));
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn mirror_mode_set_rejects_missing_arguments() {
        assert_eq!(
            unsafe { rbd_mirror_mode_set(ptr::null_mut(), 0) },
            -libc::EINVAL
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn mirror_remote_namespace_set_rejects_missing_arguments() {
        assert_eq!(
            unsafe { rbd_mirror_remote_namespace_set(ptr::null_mut(), c"ns".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_mirror_remote_namespace_set(ptr::null_mut(), ptr::null()) },
            -libc::EINVAL
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn mirror_peer_site_add_rejects_missing_arguments() {
        let mut uuid = [0u8; 37];
        assert_eq!(
            unsafe {
                rbd_mirror_peer_site_add(
                    ptr::null_mut(),
                    uuid.as_mut_ptr().cast(),
                    37,
                    2,
                    c"site".as_ptr(),
                    c"client".as_ptr(),
                )
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_mirror_peer_site_add(
                    ptr::null_mut(),
                    uuid.as_mut_ptr().cast(),
                    37,
                    2,
                    ptr::null(),
                    c"client".as_ptr(),
                )
            },
            -libc::EINVAL
        );
        // A null uuid out-pointer is refused before the context is touched: a
        // peer must never be registered behind a caller that cannot learn its
        // UUID.
        assert_eq!(
            unsafe {
                rbd_mirror_peer_site_add(
                    ptr::dangling_mut::<c_void>(),
                    ptr::null_mut(),
                    37,
                    2,
                    c"site".as_ptr(),
                    c"client".as_ptr(),
                )
            },
            -libc::EINVAL
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn mirror_peer_site_add_rejects_a_short_uuid_buffer() {
        let mut uuid = [0u8; 8];
        assert_eq!(
            unsafe {
                rbd_mirror_peer_site_add(
                    ptr::null_mut(),
                    uuid.as_mut_ptr().cast(),
                    8,
                    2,
                    c"site".as_ptr(),
                    c"client".as_ptr(),
                )
            },
            -libc::E2BIG
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn mirror_peer_site_add_rejects_a_tx_only_direction() {
        let mut uuid = [0u8; 37];
        assert_eq!(
            unsafe {
                rbd_mirror_peer_site_add(
                    ptr::null_mut(),
                    uuid.as_mut_ptr().cast(),
                    37,
                    1,
                    c"site".as_ptr(),
                    c"client".as_ptr(),
                )
            },
            -libc::EINVAL
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn mirror_peer_site_setters_reject_missing_arguments() {
        assert_eq!(
            unsafe { rbd_mirror_peer_site_remove(ptr::null_mut(), c"uuid".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_mirror_peer_site_set_client_name(
                    ptr::null_mut(),
                    c"uuid".as_ptr(),
                    c"client".as_ptr(),
                )
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_mirror_peer_site_set_name(ptr::null_mut(), c"uuid".as_ptr(), c"site".as_ptr())
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_mirror_peer_site_set_direction(ptr::null_mut(), c"uuid".as_ptr(), 2) },
            -libc::EINVAL
        );
        let mut uuid = [0u8; 37];
        assert_eq!(
            unsafe {
                rbd_mirror_peer_add(
                    ptr::null_mut(),
                    uuid.as_mut_ptr().cast(),
                    37,
                    c"site".as_ptr(),
                    c"client".as_ptr(),
                )
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_mirror_peer_remove(ptr::null_mut(), c"uuid".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_mirror_peer_set_client(ptr::null_mut(), c"uuid".as_ptr(), c"client".as_ptr())
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_mirror_peer_set_cluster(ptr::null_mut(), c"uuid".as_ptr(), c"site".as_ptr())
            },
            -libc::EINVAL
        );
    }
}
