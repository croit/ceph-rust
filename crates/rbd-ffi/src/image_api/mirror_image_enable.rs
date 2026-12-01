// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned C mirror-image enable/disable entry points.
//!
//! `rbd_mirror_image_enable`, `rbd_mirror_image_enable2`, and
//! `rbd_mirror_image_disable` drive the pool `rbd_mirroring` record, the
//! journal header in the metadata pool, and the snapshot-mirror primary snapshot
//! of an opened image. All three are under `experimental-write`.

pub(super) use super::mirror_image::{
    MODE_JOURNAL, MODE_SNAPSHOT, SNAP_STATE_NON_PRIMARY, SNAP_STATE_NON_PRIMARY_DEMOTED,
    SNAP_STATE_PRIMARY, SNAP_STATE_PRIMARY_DEMOTED,
};
use super::wire::{dec, dec_u64, enc_string_input};
use super::{
    ImageHandle, context_errno, head_errno, head_object_name,
    mirror_image::{
        MirrorImageRecord, dec_mirror_image_reply, journal_codec_errno, journal_decode_errno,
    },
    mirror_image_info::{PromotionState, journal_promotion, snapshot_promotion},
    mirror_pool::{self, MODE_IMAGE as POOL_MODE_IMAGE},
    read_errno,
};
use crate::rados_context::{ClassReadError, RadosContextPair};
use rustyrados::diag;
use rustyrbd::{
    ChildImageSpec, FEATURE_LAYERING, JOURNAL_TAG_CLASS_NEW, JournalClientData, JournalGeometry,
    JournalTagPredecessor, SnapshotNamespace, children_list_input, decode_children_list_reply,
    decode_children_set_reply, decode_journal_client_set, decode_journal_tag,
    encode_image_client_data, encode_tag_data, get_children_input, journal_client_register_input,
    journal_client_unregister_input, journal_create_input, journal_get_tag_input,
    journal_tag_create_input,
};
use std::{
    ffi::{CStr, CString, c_int, c_void},
    io::Read,
    sync::Arc,
};

const MIRROR_OBJECT: &CStr = c"rbd_mirroring";
const JOURNAL_CLASS: &CStr = c"journal";
const RBD_INFO_OBJECT: &CStr = c"rbd_info";
const CHILDREN_OBJECT: &CStr = c"rbd_children";

/// Pinned RBD feature bits touched by the enable/disable paths.
const FEATURE_EXCLUSIVE_LOCK: u64 = 1 << 2;
pub(super) const FEATURE_JOURNALING: u64 = 1 << 6;

/// Pinned `cls::rbd::MirrorImageState` values.
const STATE_DISABLING: i32 = 0;
const STATE_DISABLED: u32 = 2;
pub(super) const STATE_ENABLED: i32 = 1;

#[cfg(feature = "lab-diagnostics")]
static LAB_FAIL_NEXT_JOURNAL_CLEANUP: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Pinned `CEPH_NOSNAP`.
pub(super) const NO_SNAP: u64 = u64::MAX;

/// Pinned `rbd_mirroring_max_mirroring_snapshots` default.
const MAX_MIRROR_SNAPSHOTS: u64 = 5;

/// Pinned Linux compatibility restart status; current unlink class returns0
/// when removing the last peer. EAGAIN11 must remain an ordinary error.
const E_RESTART: i32 = 85;

/// One observed snapshot: id, namespace, and name.
pub(super) type SnapEntry = (u64, SnapshotNamespace, Vec<u8>);

/// Pinned `rbd_journal_order` / `rbd_journal_splay_width` defaults.
const JOURNAL_DEFAULT_ORDER: u8 = 24;
const JOURNAL_DEFAULT_SPLAY: u8 = 4;

/// Build the journal header object name (`journal.<image_id>`).
fn journal_object_name(image_id: &[u8]) -> Result<CString, c_int> {
    let mut bytes = b"journal.".to_vec();
    bytes.extend_from_slice(image_id);
    CString::new(bytes).map_err(|_| -libc::EINVAL)
}

/// Encode one `MirrorImage` record (pinned version 2) after the image id
/// string, as the `mirror_image_set` input.
fn enc_mirror_image_set(
    image_id: &[u8],
    global_id: &[u8],
    mode: i32,
    state: i32,
) -> Result<Vec<u8>, c_int> {
    let mut body = Vec::with_capacity(global_id.len() + 2);
    body.extend_from_slice(&enc_string_input(global_id)?);
    body.push(state as u8);
    body.push(mode as u8);
    let mut out = enc_string_input(image_id)?;
    out.push(2); // struct_v
    out.push(1); // struct_compat
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Write the mirror record with the given mode and state.
pub(super) fn set_mirror_image(
    contexts: &RadosContextPair,
    image_id: &[u8],
    global_id: &[u8],
    mode: i32,
    state: i32,
) -> c_int {
    let input = match enc_mirror_image_set(image_id, global_id, mode, state) {
        Ok(input) => input,
        Err(status) => return status,
    };
    contexts.class_write_exec_op(MIRROR_OBJECT, c"rbd", c"mirror_image_set", &input)
}

/// Remove the mirror record.
fn remove_mirror_image(contexts: &RadosContextPair, image_id: &[u8]) -> c_int {
    let input = match enc_string_input(image_id) {
        Ok(input) => input,
        Err(status) => return status,
    };
    contexts.class_write_exec_op(MIRROR_OBJECT, c"rbd", c"mirror_image_remove", &input)
}

/// Final image retirement also handles a registration retained by forced
/// internal journal disable, including a header-absent resumed removal.
pub(super) fn remove_mirror_registration(contexts: &RadosContextPair, image_id: &[u8]) -> c_int {
    let status = remove_mirror_image(contexts, image_id);
    if status == -libc::ENOENT || status == -libc::EOPNOTSUPP {
        0
    } else {
        status
    }
}

/// Read the mirror record; `None` when the object reports `-ENOENT`.
pub(super) fn get_mirror_record(
    contexts: &RadosContextPair,
    image_id: &[u8],
) -> Result<Option<MirrorImageRecord>, c_int> {
    let input = enc_string_input(image_id)?;
    let reply =
        match contexts.read_class_object_in(MIRROR_OBJECT, c"rbd", c"mirror_image_get", &input) {
            Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => return Ok(None),
            Err(error) => return Err(read_errno(error)),
            Ok(reply) => reply,
        };
    Ok(Some(dec_mirror_image_reply(&reply)?))
}

/// Generate a fresh 36-character dashed mirror UUID from the OS entropy
/// source, matching the reference `uuid_d` format.
pub(super) fn random_mirror_uuid() -> Result<Vec<u8>, c_int> {
    let mut bytes = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut bytes))
        .map_err(|_| -libc::EIO)?;
    let hex: Vec<u8> = bytes
        .iter()
        .flat_map(|byte| format!("{byte:02x}").into_bytes())
        .collect();
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(&hex[0..8]);
    out.push(b'-');
    out.extend_from_slice(&hex[8..12]);
    out.push(b'-');
    out.extend_from_slice(&hex[12..16]);
    out.push(b'-');
    out.extend_from_slice(&hex[16..20]);
    out.push(b'-');
    out.extend_from_slice(&hex[20..32]);
    Ok(out)
}

/// Read one `conf_` override: the image header metadata wins over the pool
/// `rbd_info` metadata; `None` when neither carries the key.
/// Read one `conf_` override: the image header metadata wins over the pool
/// `rbd_info` metadata. `Ok(None)` when neither carries the key.
fn conf_override(
    contexts: &RadosContextPair,
    image_id: &[u8],
    key: &[u8],
) -> Result<Option<Vec<u8>>, c_int> {
    let mut name = b"conf_".to_vec();
    name.extend_from_slice(key);
    let input = enc_string_input(&name)?;
    let header = head_object_name(image_id).map_err(|_| -libc::EINVAL)?;
    match contexts.read_class_object_in(&header, c"rbd", c"metadata_get", &input) {
        Ok(reply) => {
            let mut rest = reply.as_slice();
            let value = dec(&mut rest)?;
            if !rest.is_empty() {
                return Err(-libc::EIO);
            }
            return Ok(Some(value));
        }
        Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => {}
        Err(error) => return Err(read_errno(error)),
    }
    match contexts.read_class_object_in(RBD_INFO_OBJECT, c"rbd", c"metadata_get", &input) {
        Ok(reply) => {
            let mut rest = reply.as_slice();
            let value = dec(&mut rest)?;
            if !rest.is_empty() {
                return Err(-libc::EIO);
            }
            Ok(Some(value))
        }
        Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => Ok(None),
        Err(error) => Err(read_errno(error)),
    }
}

/// Resolve the pinned journal parameters: order and splay from the `conf_`
/// overrides with the pinned defaults, and the journal pool (empty means the
/// image's data pool).
fn journal_conf(contexts: &RadosContextPair, image_id: &[u8]) -> Result<(u8, u8, Vec<u8>), c_int> {
    let order = conf_override(contexts, image_id, b"rbd_journal_order")?
        .and_then(|raw| std::str::from_utf8(&raw).ok()?.parse::<u8>().ok())
        .unwrap_or(JOURNAL_DEFAULT_ORDER);
    let splay = conf_override(contexts, image_id, b"rbd_journal_splay_width")?
        .and_then(|raw| std::str::from_utf8(&raw).ok()?.parse::<u8>().ok())
        .unwrap_or(JOURNAL_DEFAULT_SPLAY);
    let pool = conf_override(contexts, image_id, b"rbd_journal_pool")?.unwrap_or_default();
    Ok((order, splay, pool))
}

/// The `pool_id` argument of the journal `create` class method: `-1` when the
/// journal lives in the image's data pool, the resolved pool ID otherwise.
fn journal_pool_id(contexts: &RadosContextPair, pool_name: &[u8]) -> Result<i64, c_int> {
    if pool_name.is_empty() {
        return Ok(-1);
    }
    let pools = contexts.pool_list().map_err(context_errno)?;
    pools
        .into_iter()
        .find(|(_, name)| name.as_slice() == pool_name)
        .map(|(id, _)| id)
        .ok_or(-libc::ENOENT)
}

/// Encode the fresh local-owner `TagData` (empty mirror UUID and predecessor).
fn local_tag_data() -> Vec<u8> {
    encode_tag_data(
        b"",
        &JournalTagPredecessor {
            mirror_uuid: Vec::new(),
            commit_valid: false,
            tag_tid: 0,
            entry_tid: 0,
        },
    )
    .expect("fixed-size tag data encodes")
}

/// Create the image journal in the image's metadata pool: the `create` class
/// method, a fresh tag with the local owner data, and the image client
/// registration.
fn create_journal(
    contexts: &RadosContextPair,
    image_id: &[u8],
    order: u8,
    splay: u8,
    pool_id: i64,
) -> c_int {
    if !(12..=26).contains(&order) {
        return -libc::EDOM;
    }
    if splay == 0 {
        return -libc::EINVAL;
    }
    let object = match journal_object_name(image_id) {
        Ok(object) => object,
        Err(status) => return status,
    };
    let input = journal_create_input(order, splay, pool_id);
    let status = contexts.class_write_exec_op(&object, JOURNAL_CLASS, c"create", &input);
    if status != 0 {
        return status;
    }
    let tag_data = local_tag_data();
    let result = (|| -> c_int {
        loop {
            let reply = match contexts.read_class_object_in(
                &object,
                JOURNAL_CLASS,
                c"get_next_tag_tid",
                &[],
            ) {
                Ok(reply) => reply,
                Err(error) => return read_errno(error),
            };
            let mut rest = reply.as_slice();
            let tid = match dec_u64(&mut rest) {
                Ok(tid) => tid,
                Err(status) => return status,
            };
            if !rest.is_empty() {
                return -libc::EIO;
            }
            let input = match journal_tag_create_input(tid, JOURNAL_TAG_CLASS_NEW, &tag_data) {
                Ok(input) => input,
                Err(error) => return journal_codec_errno(error),
            };
            let status =
                contexts.class_write_exec_op(&object, JOURNAL_CLASS, c"tag_create", &input);
            if status == -libc::ESTALE {
                // A concurrent tag allocation advanced the tid: retry from the
                // next tid, matching the reference.
                continue;
            }
            if status != 0 {
                return status;
            }
            let reply = match contexts.read_class_object_in(
                &object,
                JOURNAL_CLASS,
                c"get_tag",
                &journal_get_tag_input(tid),
            ) {
                Ok(reply) => reply,
                Err(error) => return read_errno(error),
            };
            let tag = match decode_journal_tag(&reply) {
                Ok(tag) => tag,
                Err(error) => return journal_decode_errno(error),
            };
            let data = encode_image_client_data(tag.tag_class, false);
            let input = match journal_client_register_input(b"", &data) {
                Ok(input) => input,
                Err(error) => return journal_codec_errno(error),
            };
            return contexts.class_write_exec_op(
                &object,
                JOURNAL_CLASS,
                c"client_register",
                &input,
            );
        }
    })();
    if result != 0 {
        // The header is ours: remove the partial journal, keep the error.
        let cleanup = remove_journal(contexts, image_id);
        if cleanup != 0 {
            diag!("WARNING RBD journal create cleanup failed ({cleanup})");
        }
    }
    result
}

/// Remove the image journal header object from the metadata pool; a missing
/// object is not an error.
fn remove_journal(contexts: &RadosContextPair, image_id: &[u8]) -> c_int {
    let object = match journal_object_name(image_id) {
        Ok(object) => object,
        Err(status) => return status,
    };
    match contexts.stat_pool_object(&object) {
        0 => {}
        status if status == -libc::ENOENT => return 0,
        status => return status,
    }
    contexts.remove_pool_object(&object)
}

/// Create the image journal from the effective journal configuration
/// (`rbd_journal_order`, `rbd_journal_splay_width`, `rbd_journal_pool`).
pub(crate) fn create_image_journal(contexts: &RadosContextPair, image_id: &[u8]) -> c_int {
    create_image_journal_with(contexts, image_id, None, None, None)
}

/// Create the image journal with optional explicit create options. `None`
/// selects the effective `rbd_journal_*` configuration; an explicit empty
/// pool name selects the metadata pool. The caller has already narrowed and
/// range-checked explicit order/width values.
pub(crate) fn create_image_journal_with(
    contexts: &RadosContextPair,
    image_id: &[u8],
    order: Option<u8>,
    splay: Option<u8>,
    pool_name: Option<&[u8]>,
) -> c_int {
    let (conf_order, conf_splay, conf_pool) = match journal_conf(contexts, image_id) {
        Ok(conf) => conf,
        Err(status) => return status,
    };
    let order = order.unwrap_or(conf_order);
    let splay = splay.unwrap_or(conf_splay);
    let pool_name = pool_name.map(<[u8]>::to_vec).unwrap_or(conf_pool);
    let pool = match journal_pool_id(contexts, &pool_name) {
        Ok(pool) => pool,
        Err(status) => return status,
    };
    create_journal(contexts, image_id, order, splay, pool)
}

/// Whether the image journal header object already exists.
pub(crate) fn journal_header_present(
    contexts: &RadosContextPair,
    image_id: &[u8],
) -> Result<bool, c_int> {
    let object = journal_object_name(image_id)?;
    match contexts.stat_pool_object(&object) {
        0 => Ok(true),
        status if status == -libc::ENOENT => Ok(false),
        status => Err(status),
    }
}

/// Remove the image journal from the pool that owns it: the journal data
/// objects (prefix `journal_data.<metadata pool id>.<image_id>.`) in the
/// journal pool, then the header object in the metadata pool. A missing
/// journal is not an error.
pub(crate) fn remove_image_journal(contexts: &RadosContextPair, image_id: &[u8]) -> c_int {
    let (metadata_pool, namespace) = contexts.metadata_location();
    let object = match journal_object_name(image_id) {
        Ok(object) => object,
        Err(status) => return status,
    };
    match contexts.stat_pool_object(&object) {
        0 => {}
        status if status == -libc::ENOENT => return 0,
        status => return status,
    }
    let metadata = match read_journal_removal_metadata(|method| {
        contexts
            .read_class_object_in(&object, JOURNAL_CLASS, method, &[])
            .map_err(read_errno)
    }) {
        Ok(metadata) => metadata,
        Err(status) => return status,
    };
    let (pool, namespace) = journal_data_location(metadata_pool, namespace, metadata.pool);
    retire_journal_storage(
        || {
            if pool == metadata_pool {
                remove_journal_data_objects(metadata_pool, image_id, metadata, |object| {
                    contexts.remove_pool_object(object)
                })
            } else {
                let journal_ctx = match contexts.for_pool_namespace(pool, namespace) {
                    Ok(contexts) => contexts,
                    Err(error) => {
                        let status = context_errno(error);
                        // A deleted pool cannot retain journal DATA. Preserve
                        // all other failures, including permission errors.
                        return if status == -libc::ENOENT {
                            Ok(())
                        } else {
                            Err(status)
                        };
                    }
                };
                remove_journal_data_objects(metadata_pool, image_id, metadata, |object| {
                    journal_ctx.remove_pool_object(object)
                })
            }
        },
        || remove_journal(contexts, image_id),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct JournalRemovalMetadata {
    pool: i64,
    first_object: u64,
    last_object: u64,
}

/// Read only the metadata required to address the retained sets. Client
/// cardinality cannot block force removal; no client or event replay occurs.
fn read_journal_removal_metadata(
    mut read: impl FnMut(&CStr) -> Result<Vec<u8>, c_int>,
) -> Result<JournalRemovalMetadata, c_int> {
    let order = read(c"get_order")?;
    let [_order] = order.as_slice() else {
        return Err(-libc::EBADMSG);
    };
    let width = read(c"get_splay_width")?;
    let [width] = width.as_slice() else {
        return Err(-libc::EBADMSG);
    };
    let pool = i64::from_le_bytes(
        read(c"get_pool_id")?
            .try_into()
            .map_err(|_| -libc::EBADMSG)?,
    );
    let minimum = u64::from_le_bytes(
        read(c"get_minimum_set")?
            .try_into()
            .map_err(|_| -libc::EBADMSG)?,
    );
    let active = u64::from_le_bytes(
        read(c"get_active_set")?
            .try_into()
            .map_err(|_| -libc::EBADMSG)?,
    );
    // Order bounds apply to creation, not retirement. A damaged order byte
    // cannot change the set/member addresses needed for deletion.
    if *width == 0 || minimum > active {
        return Err(-libc::EBADMSG);
    }
    let geometry = JournalGeometry {
        order: *_order,
        splay_width: *width,
        pool_id: pool,
        minimum_set: minimum,
        active_set: active,
    };
    let last_object = geometry.last_object().map_err(journal_codec_errno)?;
    let first_object = geometry
        .object_number(minimum, 0)
        .map_err(|_| -libc::EBADMSG)?;
    Ok(JournalRemovalMetadata {
        pool,
        first_object,
        last_object,
    })
}

/// A separately selected journal pool uses a fresh default-namespace ioctx.
/// Only journals stored beside their header inherit the image namespace.
fn journal_data_location(metadata_pool: i64, namespace: &[u8], journal_pool: i64) -> (i64, &[u8]) {
    if journal_pool < 0 || journal_pool == metadata_pool {
        (metadata_pool, namespace)
    } else {
        (journal_pool, b"")
    }
}

/// Keep the durable journal pool identity until every data deletion succeeds.
/// No journal payload decoding or replay is needed for storage retirement.
fn retire_journal_storage(
    remove_data: impl FnOnce() -> Result<(), c_int>,
    remove_header: impl FnOnce() -> c_int,
) -> c_int {
    match remove_data() {
        Ok(()) => remove_header(),
        Err(status) => status,
    }
}

/// Exercise journal cleanup with a caller-owned ioctx in the lab.
///
/// # Safety
/// `io` is a live RADOS ioctx and `image_id` is a valid C string.
#[cfg(feature = "lab-diagnostics")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_lab_remove_image_journal(
    io: *mut c_void,
    image_id: *const std::ffi::c_char,
) -> c_int {
    if io.is_null() || image_id.is_null() {
        return -libc::EINVAL;
    }
    let contexts = match unsafe { RadosContextPair::duplicate_from(io) } {
        Ok(contexts) => contexts,
        Err(error) => return context_errno(error),
    };
    remove_image_journal(&contexts, unsafe { CStr::from_ptr(image_id) }.to_bytes())
}

/// Build the journal data object name prefix
/// (`journal_data.<metadata pool id>.<image_id>.`).
fn journal_data_prefix(metadata_pool: i64, image_id: &[u8]) -> Vec<u8> {
    let mut prefix = b"journal_data.".to_vec();
    prefix.extend_from_slice(metadata_pool.to_string().as_bytes());
    prefix.push(b'.');
    prefix.extend_from_slice(image_id);
    prefix.push(b'.');
    prefix
}

/// Visit every splay member of every retained set with constant memory.
fn remove_journal_data_objects(
    metadata_pool: i64,
    image_id: &[u8],
    metadata: JournalRemovalMetadata,
    mut remove: impl FnMut(&CStr) -> c_int,
) -> Result<(), c_int> {
    let prefix = journal_data_prefix(metadata_pool, image_id);
    for number in metadata.first_object..=metadata.last_object {
        let mut name = prefix.clone();
        name.extend_from_slice(number.to_string().as_bytes());
        let object = CString::new(name).map_err(|_| -libc::EINVAL)?;
        let status = remove(&object);
        if status != 0 && status != -libc::ENOENT {
            return Err(status);
        }
    }
    Ok(())
}

/// One decoded journal client with its mirror-peer sync points.
type ClientVisit<'a> = rustyrbd::JournalClient<'a>;

/// Enumerate stored client keys rather than class client_list, which loses
/// the OSD continuation bit and cannot advance beyond a capped empty-ID row.
fn visit_journal_client_pages(
    mut read: impl FnMut(&CStr) -> Result<(crate::rados_context::DirectoryEntries, bool), c_int>,
    mut visit: impl FnMut(ClientVisit<'_>) -> Result<(), c_int>,
) -> Result<(), c_int> {
    let mut cursor = CString::new(Vec::new()).map_err(|_| -libc::EINVAL)?;
    loop {
        let (page, more) = match read(&cursor) {
            Err(status) if status == -libc::ENOENT => return Ok(()),
            result => result?,
        };
        if page.len() > 64 || (page.is_empty() && more) {
            return Err(-libc::EBADMSG);
        }
        for (key, value) in page {
            if key.as_slice() <= cursor.to_bytes() || !key.starts_with(b"client_") {
                return Err(-libc::EBADMSG);
            }
            let next = CString::new(key.clone()).map_err(|_| -libc::EBADMSG)?;
            let mut reply = 1u32.to_le_bytes().to_vec();
            reply.extend_from_slice(&value);
            let clients = decode_journal_client_set(&reply).map_err(|error| {
                if error == denc::Error::NoSpace {
                    -libc::ENOMEM
                } else {
                    -libc::EBADMSG
                }
            })?;
            let client = clients.into_iter().next().ok_or(-libc::EBADMSG)?;
            // The pinned mirror paths refuse sync points whose snapshot
            // namespace is unknown.
            if let JournalClientData::MirrorPeer { sync_points, .. } = &client.data
                && sync_points
                    .iter()
                    .any(|point| matches!(point.namespace, SnapshotNamespace::Unknown(_)))
            {
                return Err(-libc::EOPNOTSUPP);
            }
            if &key[7..] != client.id {
                return Err(-libc::EBADMSG);
            }
            visit(client)?;
            cursor = next;
        }
        if !more {
            return Ok(());
        }
    }
}

fn visit_journal_clients(
    contexts: &RadosContextPair,
    image_id: &[u8],
    visit: impl FnMut(ClientVisit<'_>) -> Result<(), c_int>,
) -> Result<(), c_int> {
    let object = journal_object_name(image_id)?;
    visit_journal_client_pages(
        |after| contexts.metadata_omap_page(&object, after, c"client_", 64),
        visit,
    )
}

/// Unregister one journal client.
fn journal_client_unregister(
    contexts: &RadosContextPair,
    image_id: &[u8],
    client_id: &[u8],
) -> c_int {
    let object = match journal_object_name(image_id) {
        Ok(object) => object,
        Err(status) => return status,
    };
    let input = match journal_client_unregister_input(client_id) {
        Ok(input) => input,
        Err(error) => return journal_codec_errno(error),
    };
    let status = contexts.class_write_exec_op(&object, JOURNAL_CLASS, c"client_unregister", &input);
    if status == -libc::ENOENT { 0 } else { status }
}

/// Observe the head and the snapshot infos; the returned ids are in
/// descending (newest-first) order.
pub(super) fn observe_snapshots(
    contexts: &RadosContextPair,
    image_id: &[u8],
) -> Result<(u64, Vec<SnapEntry>), c_int> {
    let mut pair = contexts.duplicate_metadata_pair().map_err(context_errno)?;
    let observed = pair
        .observe_read_only_head_by_id_allocated(image_id.to_vec())
        .map_err(head_errno)?;
    let version = observed.head.user_version();
    let mut snaps = Vec::with_capacity(observed.head.snap_context().ids.len());
    for &snapshot_id in &observed.head.snap_context().ids {
        let info = pair
            .observe_snapshot_info_allocated(image_id, snapshot_id)
            .map_err(read_errno)?;
        if info.user_version != version {
            return Err(-libc::EAGAIN);
        }
        snaps.push((snapshot_id, info.value.namespace, info.value.name));
    }
    Ok((version, snaps))
}

/// The pinned `can_create_primary_snapshot` result: `Denied` maps to the
/// reference's `-EINVAL`, `Allowed` carries the promote-only outputs
/// (`requires_orphan`, `rollback_snap_id = CEPH_NOSNAP` when none).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PrimarySnapshotGate {
    Denied,
    Allowed {
        requires_orphan: bool,
        rollback_snap_id: u64,
    },
}

/// The pinned `can_create_primary_snapshot` check over the newest-first
/// mirror snapshots, with the demoted/force parameters of the reference. The
/// newest mirror snapshot is the first (lowest-index) mirror namespace in
/// `snaps`; the rollback candidate scan starts with the next-older entry.
///
/// `demoted` marks the promotion of a locally demoted image (promotion state
/// ORPHAN): that flip-back needs no force. The enable and mirror-snapshot
/// creation paths pass `false` and keep refusing a demoted head, because a
/// primary mirror snapshot on a non-primary image would corrupt the role
/// (spec ffi-mirror-image-promote, "Snapshot mode"; live cell
/// `mirror-wp8-nonprimary` flip table).
pub(super) fn can_create_primary_snapshot(
    snaps: &[SnapEntry],
    demoted: bool,
    force: bool,
) -> PrimarySnapshotGate {
    let allowed = PrimarySnapshotGate::Allowed {
        requires_orphan: false,
        rollback_snap_id: NO_SNAP,
    };
    let Some(latest) = snaps
        .iter()
        .position(|(_, namespace, _)| matches!(namespace, SnapshotNamespace::Mirror { .. }))
    else {
        return allowed;
    };
    let SnapshotNamespace::Mirror {
        state, complete, ..
    } = snaps[latest].1
    else {
        unreachable!("position matched a mirror namespace");
    };
    let demoted_state =
        state == SNAP_STATE_PRIMARY_DEMOTED || state == SNAP_STATE_NON_PRIMARY_DEMOTED;
    if demoted_state && !force && !demoted {
        return PrimarySnapshotGate::Denied;
    }
    if state == SNAP_STATE_NON_PRIMARY {
        if !force || demoted {
            return PrimarySnapshotGate::Denied;
        }
        let requires_orphan = !demoted_state;
        if !complete {
            // Roll back to the next-older snapshot that is not an
            // incomplete non-primary mirror snapshot; none is an error.
            let rollback = snaps[latest + 1..].iter().find(|(_, ns, _)| {
                let SnapshotNamespace::Mirror {
                    state: older_state,
                    complete: older_complete,
                    ..
                } = ns
                else {
                    return false;
                };
                *older_state != SNAP_STATE_NON_PRIMARY || *older_complete
            });
            let Some((rollback_id, _, _)) = rollback else {
                return PrimarySnapshotGate::Denied;
            };
            return PrimarySnapshotGate::Allowed {
                requires_orphan,
                rollback_snap_id: *rollback_id,
            };
        }
        return PrimarySnapshotGate::Allowed {
            requires_orphan,
            rollback_snap_id: NO_SNAP,
        };
    }
    allowed
}

/// The peer UUIDs of a primary/demoted mirror snapshot: every peer of the
/// pool's `mirror_peer_list` that is not `RX`-only (a peer that only receives
/// does not replicate the snapshot).
pub(super) fn mirror_peer_uuids(contexts: &RadosContextPair) -> Result<Vec<Vec<u8>>, c_int> {
    let reply = contexts
        .read_class_object_in(MIRROR_OBJECT, c"rbd", c"mirror_peer_list", &[])
        .map_err(read_errno)?;
    let mut rest = reply.as_slice();
    let records = mirror_pool::dec_peer_records(&mut rest)?;
    Ok(transmit_peer_uuids(records))
}

/// The UUIDs of the peers that transmit: everything except the `RX`-only
/// direction.
fn transmit_peer_uuids(records: Vec<mirror_pool::PeerRecord>) -> Vec<Vec<u8>> {
    records
        .into_iter()
        .filter(|record| record.direction != mirror_pool::DIR_RX)
        .map(|record| record.uuid)
        .collect()
}

/// Create the primary mirror snapshot of snapshot-mode enable: the gate,
/// then the shared core with the pinned enable flags (no orphan, no
/// rollback, no empty-peer tolerance). Returns the allocated snapshot id.
fn create_primary_snapshot(
    handle: &ImageHandle,
    contexts: &RadosContextPair,
    image_id: &[u8],
    global_id: &[u8],
    clean_since: u64,
) -> Result<u64, c_int> {
    let (_, snaps) = observe_snapshots(contexts, image_id)?;
    match can_create_primary_snapshot(&snaps, false, false) {
        PrimarySnapshotGate::Allowed { .. } => {}
        PrimarySnapshotGate::Denied => return Err(-libc::EINVAL),
    }
    create_mirror_snapshot(
        handle,
        image_id,
        global_id,
        b".mirror.primary.",
        MirrorSnapshotKind {
            state: SNAP_STATE_PRIMARY,
            // The enable and create paths accept an empty peer set.
            complete: false,
            clean_since,
            ignore_empty_peers: true,
        },
    )
    .and_then(|commit| commit.finish(handle))
}

/// A published snapshot awaiting outer notification and peer maintenance.
pub(super) struct MirrorSnapshotCommit {
    committed: crate::flat_writer::CommittedUpdate,
    snapshot_id: u64,
    image_id: Vec<u8>,
    peers: Vec<Vec<u8>>,
}

impl MirrorSnapshotCommit {
    pub(super) fn finish(self, handle: &ImageHandle) -> Result<u64, c_int> {
        let status = self.committed.finish(|| handle.notify_committed_update());
        if status != 0 {
            return Err(status);
        }
        match unlink_peer_maintenance(handle, &self.image_id, &self.peers) {
            0 => Ok(self.snapshot_id),
            status => Err(status),
        }
    }
}

/// The pinned namespace shape of one new mirror snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct MirrorSnapshotKind {
    pub(super) state: u8,
    pub(super) complete: bool,
    /// `clean_since_snap_id`: 0 for a clean image, `CEPH_NOSNAP` otherwise.
    pub(super) clean_since: u64,
    pub(super) ignore_empty_peers: bool,
}

/// Take the exclusive-lock owner before a mirror snapshot is published.
///
/// Ownership is the precondition of the journaled snapshot transaction: the
/// owner acquisition opens the journal session of a JOURNALING image, and the
/// transaction refuses `-EROFS` while that session is closed. A writer that
/// already owns the image revalidates its authority; `-ERESTART` re-observes
/// and retries (the user snapshot create's owner loop).
pub(super) fn acquire_snapshot_owner(writer: &mut crate::FlatImageWriter) -> Result<(), c_int> {
    loop {
        match writer.try_acquire_managed_owner() {
            Ok(()) => return Ok(()),
            Err(error) if error.status() == -crate::ERESTART => continue,
            Err(error) => return Err(error.status()),
        }
    }
}

/// Create a mirror snapshot with the given name prefix and namespace shape.
/// The shared core of the enable, promote, demote, and create-snapshot paths:
/// `snapshot_add` with the mirror namespace, the object-map snapshot copy when
/// the object map is on, the image update notification, and the `unlink_peer`
/// maintenance. Returns the allocated snapshot id on success.
pub(super) fn create_mirror_snapshot(
    handle: &ImageHandle,
    image_id: &[u8],
    global_id: &[u8],
    prefix: &[u8],
    kind: MirrorSnapshotKind,
) -> Result<MirrorSnapshotCommit, c_int> {
    let contexts = &handle._contexts;
    let uuid = random_mirror_uuid()?;
    let mut name = prefix.to_vec();
    name.extend_from_slice(global_id);
    name.push(b'.');
    name.extend_from_slice(&uuid);
    let peers = mirror_peer_uuids(contexts)?;
    if peers.is_empty() && !kind.ignore_empty_peers {
        return Err(-libc::EINVAL);
    }
    let namespace = SnapshotNamespace::Mirror {
        state: kind.state,
        complete: kind.complete,
        peer_uuids: peers.clone(),
        primary_mirror_uuid: Vec::new(),
        primary_snap_id: kind.clean_since,
        last_copied_object_number: 0,
        snap_seqs: Vec::new(),
    };
    let writer = handle.admin_writer(super::AdminOp::MirrorImageCreateSnapshot)?;
    let (committed, snapshot_id) = {
        let mut writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
        // The snapshot is published through the journaled metadata transaction,
        // which needs the exclusive-lock owner (and with it the journal
        // session) before it starts: a fresh handle of a JOURNALING image
        // would otherwise answer -EROFS from the closed journal session. The
        // user snapshot create takes the same owner first; a handle that
        // already owns the image only revalidates it in the preflight, and a
        // NON_PRIMARY handle has no exclusive-lock capability and needs none.
        if writer.has_exclusive_lock_feature() && !writer.recovery_has_owner() {
            acquire_snapshot_owner(&mut writer)?;
        }
        writer.commit_create_snapshot_with_id(&name, &namespace)?
    };
    Ok(MirrorSnapshotCommit {
        committed,
        snapshot_id,
        image_id: image_id.to_vec(),
        peers,
    })
}

/// The pinned `unlink_peer` maintenance after a primary snapshot: unlink a
/// peer from one mirror snapshot, removing the snapshot when it loses its
/// last peer while a newer mirror snapshot exists.
fn unlink_peer_maintenance(handle: &ImageHandle, image_id: &[u8], peers: &[Vec<u8>]) -> c_int {
    let contexts = &handle._contexts;
    loop {
        let target = match select_unlink_target(contexts, image_id, peers) {
            Ok(target) => target,
            Err(status) => return status,
        };
        let Some(target) = target else {
            return 0;
        };
        let status = unlink_one_peer(
            contexts,
            image_id,
            target.0,
            &target.1,
            true,
            |namespace, name| retire_handle_snapshot(handle, namespace, name),
        );
        if status != 0 && status != -libc::ENOENT && status != -libc::EINVAL {
            // The reference treats the maintenance as non-fatal.
            diag!(
                "WARNING MIRROR UNLINK PEER image={} snap={} status={status}",
                String::from_utf8_lossy(image_id),
                target.0
            );
            return 0;
        }
    }
}

/// Select the next (snapshot id, peer) pair to unlink, following the pinned
/// two-pass rule over the ascending snapshot list.
fn select_unlink_target(
    contexts: &RadosContextPair,
    image_id: &[u8],
    peers: &[Vec<u8>],
) -> Result<Option<(u64, Vec<u8>)>, c_int> {
    let (_, snaps_desc) = observe_snapshots(contexts, image_id)?;
    let mut snaps = snaps_desc;
    snaps.reverse(); // ascending by id, matching the reference snap_info map
    // Pass 1: a mirror snapshot with an empty peer set, or a primary
    // snapshot that is not complete and carries the peer.
    for peer in peers {
        for (snapshot_id, namespace, _) in &snaps {
            let SnapshotNamespace::Mirror {
                state,
                complete,
                peer_uuids,
                ..
            } = namespace
            else {
                continue;
            };
            if peer_uuids.is_empty()
                || (peer_uuids.iter().any(|p| p == peer) && *state == 0 && !*complete)
            {
                return Ok(Some((*snapshot_id, peer.clone())));
            }
        }
    }
    // Pass 2: more than the pinned maximum of primary snapshots linked to
    // one peer since the last promotion.
    for peer in peers {
        let mut count = 0u64;
        let mut unlink_snap_id = 0u64;
        for (snapshot_id, namespace, _) in &snaps {
            let SnapshotNamespace::Mirror {
                state, peer_uuids, ..
            } = namespace
            else {
                continue;
            };
            if *state != 0 {
                count = 0;
                unlink_snap_id = 0;
                continue;
            }
            if !peer_uuids.iter().any(|p| p == peer) {
                continue;
            }
            count += 1;
            if count == MAX_MIRROR_SNAPSHOTS {
                unlink_snap_id = *snapshot_id;
            }
            if count > MAX_MIRROR_SNAPSHOTS {
                return Ok(Some((unlink_snap_id, peer.clone())));
            }
        }
    }
    Ok(None)
}

/// Run one unlink loop for a (snapshot, peer) pair until the peer is gone
/// from the snapshot (or the snapshot is removed).
fn unlink_one_peer(
    contexts: &RadosContextPair,
    image_id: &[u8],
    snapshot_id: u64,
    peer: &[u8],
    mut allow_remove: bool,
    mut retire_snapshot: impl FnMut(&SnapshotNamespace, &[u8]) -> c_int,
) -> c_int {
    let object = match head_object_name(image_id) {
        Ok(object) => object,
        Err(status) => return status,
    };
    loop {
        let (_, snaps) = match observe_snapshots(contexts, image_id) {
            Ok(snaps) => snaps,
            Err(status) => return status,
        };
        let have_newer = snaps
            .iter()
            .any(|(id, ns, _)| *id > snapshot_id && matches!(ns, SnapshotNamespace::Mirror { .. }));
        let Some(entry) = snaps.iter().find(|(id, _, _)| *id == snapshot_id) else {
            return -libc::ENOENT;
        };
        let SnapshotNamespace::Mirror { peer_uuids, .. } = &entry.1 else {
            return -libc::EINVAL;
        };
        let last_peer_gone =
            peer_uuids.is_empty() || (peer_uuids.len() == 1 && peer_uuids[0].as_slice() == peer);
        if last_peer_gone && have_newer {
            if allow_remove {
                return retire_snapshot(&entry.1, &entry.2);
            }
            // Skipping the removal leaves the snapshot in place; the peer is
            // gone, so nothing more to unlink.
            return 0;
        }
        if !peer_uuids.iter().any(|p| p.as_slice() == peer) {
            return 0;
        }
        let mut input = Vec::with_capacity(8 + 4 + peer.len());
        input.extend_from_slice(&snapshot_id.to_le_bytes());
        input.extend_from_slice(&match enc_string_input(peer) {
            Ok(input) => input,
            Err(status) => return status,
        });
        let status = contexts.class_write_exec_op(
            &object,
            c"rbd",
            c"mirror_image_snapshot_unlink_peer",
            &input,
        );
        match status {
            status if status == -E_RESTART => {
                allow_remove = true;
            }
            status if status == -libc::ENOENT => {}
            0 => {
                let notified = contexts.notify_image_update(image_id);
                if notified != 0 && notified != -libc::ENOENT {
                    diag!(
                        "WARNING MIRROR UNLINK NOTIFY image={} status={notified}",
                        String::from_utf8_lossy(image_id)
                    );
                }
            }
            other => return other,
        }
    }
}

/// The pinned disable child check: a direct child of any snapshot that
/// carries a mirror record blocks the disable with `-EBUSY`.
fn check_mirrored_children(contexts: &RadosContextPair, image_id: &[u8], features: u64) -> c_int {
    if features & FEATURE_LAYERING == 0 {
        return 0;
    }
    let (_, snaps) = match observe_snapshots(contexts, image_id) {
        Ok(snaps) => snaps,
        Err(status) => return status,
    };
    let (pool, namespace) = contexts.metadata_location();
    for (snapshot_id, _, _) in snaps {
        // v2 children from the parent header.
        let header = match head_object_name(image_id) {
            Ok(header) => header,
            Err(status) => return status,
        };
        let reply = contexts.read_class_object_in(
            &header,
            c"rbd",
            c"children_list",
            &children_list_input(snapshot_id),
        );
        let specs: Vec<ChildImageSpec> = match reply {
            Ok(reply) => match decode_children_list_reply(reply.as_slice()) {
                Ok(specs) => specs,
                Err(_) => return -libc::EIO,
            },
            Err(ClassReadError::Remote(status))
                if status == -libc::ENOENT || status == -libc::EOPNOTSUPP =>
            {
                Vec::new()
            }
            Err(error) => return read_errno(error),
        };
        for spec in specs {
            if let Err(status) =
                child_is_mirrored(contexts, spec.pool, &spec.namespace, &spec.image_id)
            {
                return status;
            }
        }
        // v1 children from the `rbd_children` object of every base-tier pool.
        let pools = match contexts.pool_list() {
            Ok(pools) => pools,
            Err(error) => return context_errno(error),
        };
        let input = match get_children_input(pool, image_id, snapshot_id) {
            Ok(input) => input,
            Err(_) => return -libc::EINVAL,
        };
        for (pool_id, _) in pools {
            let base_tier = match contexts.pool_base_tier(pool_id) {
                Ok(tier) => tier,
                Err(crate::rados_context::ContextError::Remote(status))
                    if status == -libc::ENOENT =>
                {
                    continue;
                }
                Err(error) => return context_errno(error),
            };
            if base_tier != pool_id {
                continue;
            }
            let ctx = match contexts.for_pool_namespace(pool_id, namespace) {
                Ok(ctx) => ctx,
                Err(crate::rados_context::ContextError::Remote(status))
                    if status == -libc::ENOENT =>
                {
                    continue;
                }
                Err(error) => return context_errno(error),
            };
            let reply = ctx.read_class_object_in(CHILDREN_OBJECT, c"rbd", c"get_children", &input);
            let ids: Vec<Vec<u8>> = match reply {
                Ok(reply) => match decode_children_set_reply(reply.as_slice()) {
                    Ok(ids) => ids,
                    Err(_) => return -libc::EIO,
                },
                Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => Vec::new(),
                Err(error) => return read_errno(error),
            };
            for id in ids {
                if let Err(status) = child_is_mirrored(contexts, pool_id, namespace, &id) {
                    return status;
                }
            }
        }
    }
    0
}

/// P5: the per-child decision of the public disable's child check. A child
/// blocks with `-EBUSY` when its pool carries a mirror record in ANY state,
/// and a record read failure is `-EBUSY` too (spec P5: "any result other than
/// `-ENOENT` (a record in any state, or a read error) is `-EBUSY`"). Only an
/// absent record passes.
fn child_mirror_block(read: Result<Vec<u8>, ClassReadError>) -> Result<(), c_int> {
    match read {
        Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => Ok(()),
        _ => Err(-libc::EBUSY),
    }
}

/// Read one child's mirror record in its pool and namespace. A child ioctx
/// creation failure is returned (spec P5); every other non-`-ENOENT` result
/// blocks the disable.
fn child_is_mirrored(
    contexts: &RadosContextPair,
    pool: i64,
    namespace: &[u8],
    image_id: &[u8],
) -> Result<(), c_int> {
    let ctx = contexts
        .for_pool_namespace(pool, namespace)
        .map_err(context_errno)?;
    let input = enc_string_input(image_id)?;
    child_mirror_block(ctx.read_class_object_in(MIRROR_OBJECT, c"rbd", c"mirror_image_get", &input))
}

/// Write the pinned feature mask through the `set_features` class method.
pub(super) fn set_features(
    contexts: &RadosContextPair,
    image_id: &[u8],
    new_features: u64,
    mask: u64,
) -> c_int {
    let object = match head_object_name(image_id) {
        Ok(object) => object,
        Err(status) => return status,
    };
    let mut input = Vec::with_capacity(16);
    input.extend_from_slice(&new_features.to_le_bytes());
    input.extend_from_slice(&mask.to_le_bytes());
    contexts.class_write_exec_op(&object, c"rbd", c"set_features", &input)
}

/// The pinned enable algorithm for one mode.
fn enable_impl(
    handle: &ImageHandle,
    mode: i32,
    relax_same_pool_parent_check: bool,
    image: *mut c_void,
) -> c_int {
    let image_id = handle.observed.image_id.clone();
    let contexts = &handle._contexts;

    let pool_mode = match mirror_pool::read_mirror_mode(contexts) {
        Ok(mode) => mode,
        Err(status) => return status,
    };
    if pool_mode != POOL_MODE_IMAGE {
        return -libc::EINVAL;
    }

    let mut pair = match contexts.duplicate_metadata_pair() {
        Ok(pair) => pair,
        Err(error) => return context_errno(error),
    };
    let observed = match pair.observe_read_only_head_by_id_allocated(image_id.clone()) {
        Ok(observed) => observed,
        Err(error) => return head_errno(error),
    };
    let features = observed.head.header().features;

    // The pool-wide operation allows parents in the same metadata pool,
    // including those in another namespace, to be enabled in either order.
    if let Some(parent) = observed.head.parent()
        && !(relax_same_pool_parent_check && parent.pool == contexts.metadata_location().0)
    {
        let ctx = match contexts.for_pool_namespace(parent.pool, &parent.namespace) {
            Ok(ctx) => ctx,
            Err(error) => return context_errno(error),
        };
        let input = match enc_string_input(&parent.image_id) {
            Ok(input) => input,
            Err(status) => return status,
        };
        match ctx.read_class_object_in(MIRROR_OBJECT, c"rbd", c"mirror_image_get", &input) {
            Ok(_) => {}
            Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => {
                return -libc::EINVAL;
            }
            Err(error) => return read_errno(error),
        }
    }

    // Journal mode needs the JOURNALING feature. The ordinary feature path
    // creates the journal in the owner's session and sets the bit; a direct
    // journal create plus `set_features` would race a live session.
    if mode != MODE_SNAPSHOT && features & FEATURE_JOURNALING == 0 {
        let status = enable_journal_feature(features, |request| update_features(image, request));
        if status != 0 {
            return status;
        }
    }

    let _turn = match handle.activity.reserve_write() {
        Ok(turn) => turn,
        Err(status) => return status,
    };
    _turn.wait_turn();
    enable_image(contexts, &image_id, Some(handle), mode, false).status
}

/// One feature request through the ordinary public feature path. `enabled`
/// selects `rbd_update_features`' direction; JOURNALING enable and disable both
/// need it (the feature stage owns journal creation and removal).
fn update_features_request(image: *mut c_void, features: u64, enabled: bool) -> c_int {
    unsafe { super::rbd_update_features(image, features, u8::from(enabled)) }
}

/// Enable image features through the ordinary public feature path.
fn update_features(image: *mut c_void, features: u64) -> c_int {
    update_features_request(image, features, true)
}

/// The journal-mode feature request of the public enable: `JOURNALING`, plus
/// `EXCLUSIVE_LOCK` in the same request when the image does not carry it yet
/// (journaling requires the exclusive lock; a bare `JOURNALING` request is
/// `-EINVAL`).
fn journal_feature_request(features: u64) -> u64 {
    FEATURE_JOURNALING
        | if features & FEATURE_EXCLUSIVE_LOCK == 0 {
            FEATURE_EXCLUSIVE_LOCK
        } else {
            0
        }
}

/// Run the journal-mode feature stage through the caller's feature path.
fn enable_journal_feature(features: u64, update: impl FnOnce(u64) -> c_int) -> c_int {
    update(journal_feature_request(features))
}

/// One internal enable result: the status and the mirror snapshot this call
/// created (E3). A failed create removes that snapshot and releases its id
/// (D1); a public enable leaves it in place, as stock does.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct MirrorEnable {
    pub(crate) status: c_int,
    pub(crate) snapshot_id: Option<u64>,
}

impl MirrorEnable {
    fn error(status: c_int) -> Self {
        Self {
            status,
            snapshot_id: None,
        }
    }
}

/// The durable steps of one internal enable (E1-E4 of the create addendum).
/// The fake-provider tests drive every crash state through this seam.
pub(super) trait MirrorEnableIo {
    /// E1: the image's mirror record; `None` when the record is absent.
    fn mirror_record(&mut self) -> Result<Option<MirrorImageRecord>, c_int>;
    /// E2: the journal tag owner is the local mirror daemon.
    fn journal_is_primary(&mut self) -> Result<bool, c_int>;
    /// E3: create the primary mirror snapshot and return its snapshot id.
    fn create_primary_snapshot(&mut self, global_id: &[u8], clean_since: u64)
    -> Result<u64, c_int>;
    /// E4: write the `ENABLED` record.
    fn write_enabled_record(&mut self, global_id: &[u8], mode: i32) -> c_int;
    /// E4: notify the pool watchers (a failure is logged, never returned).
    fn notify_enabled(&mut self, global_id: &[u8]);
}

/// E1-E4: the one enable implementation of the create, public enable and
/// `enable_journal_mirror` callers.
pub(super) fn run_enable(
    io: &mut impl MirrorEnableIo,
    mode: i32,
    image_clean: bool,
) -> MirrorEnable {
    let record = match io.mirror_record() {
        Ok(record) => record,
        Err(status) => return MirrorEnable::error(status),
    };
    let global_id = match record {
        Some(record) => {
            if record.mode != mode || record.state != STATE_ENABLED {
                return MirrorEnable::error(-libc::EINVAL);
            }
            // Already enabled in this mode: no further step, and no snapshot
            // of this call to clean up.
            return MirrorEnable::default();
        }
        None => match random_mirror_uuid() {
            Ok(uuid) => uuid,
            Err(status) => return MirrorEnable::error(status),
        },
    };
    let snapshot_id = if mode == MODE_SNAPSHOT {
        // `image_clean` selects the primary snapshot's clean point: a create
        // passes 0, the public enable CEPH_NOSNAP.
        let clean_since = if image_clean { 0 } else { NO_SNAP };
        match io.create_primary_snapshot(&global_id, clean_since) {
            Ok(snapshot_id) => Some(snapshot_id),
            Err(status) => return MirrorEnable::error(status),
        }
    } else {
        match io.journal_is_primary() {
            Ok(true) => {}
            Ok(false) => return MirrorEnable::error(-libc::EINVAL),
            Err(status) => return MirrorEnable::error(status),
        }
        None
    };
    let status = io.write_enabled_record(&global_id, mode);
    if status != 0 {
        return MirrorEnable {
            status,
            snapshot_id,
        };
    }
    io.notify_enabled(&global_id);
    MirrorEnable {
        status: 0,
        snapshot_id,
    }
}

/// The real E1-E4 steps over the pool classes and the image handle.
struct RadosMirrorEnable<'a> {
    contexts: &'a RadosContextPair,
    image_id: &'a [u8],
    /// The image handle E3 runs on; `None` for the journal branch.
    handle: Option<&'a ImageHandle>,
}

impl MirrorEnableIo for RadosMirrorEnable<'_> {
    fn mirror_record(&mut self) -> Result<Option<MirrorImageRecord>, c_int> {
        get_mirror_record(self.contexts, self.image_id)
    }

    fn journal_is_primary(&mut self) -> Result<bool, c_int> {
        Ok(journal_promotion(self.contexts, self.image_id)? == PromotionState::Primary)
    }

    fn create_primary_snapshot(
        &mut self,
        global_id: &[u8],
        clean_since: u64,
    ) -> Result<u64, c_int> {
        let handle = self.handle.ok_or(-libc::EINVAL)?;
        create_primary_snapshot(handle, self.contexts, self.image_id, global_id, clean_since)
    }

    fn write_enabled_record(&mut self, global_id: &[u8], mode: i32) -> c_int {
        set_mirror_image(self.contexts, self.image_id, global_id, mode, STATE_ENABLED)
    }

    fn notify_enabled(&mut self, global_id: &[u8]) {
        notify_image_state(
            self.contexts,
            self.image_id,
            global_id,
            STATE_ENABLED as u32,
        );
    }
}

/// One internal enable over the image id. SNAPSHOT mode without a caller
/// handle opens the image internally (by id, read-write) and closes it again;
/// a snapshot error wins over a close error.
pub(crate) fn enable_image(
    contexts: &RadosContextPair,
    image_id: &[u8],
    handle: Option<&ImageHandle>,
    mode: i32,
    image_clean: bool,
) -> MirrorEnable {
    if handle.is_some() || mode != MODE_SNAPSHOT {
        let mut io = RadosMirrorEnable {
            contexts,
            image_id,
            handle,
        };
        return run_enable(&mut io, mode, image_clean);
    }
    let opened = match open_internal(contexts, image_id) {
        Ok(handle) => handle,
        Err(status) => return MirrorEnable::error(status),
    };
    let outcome = {
        let mut io = RadosMirrorEnable {
            contexts,
            image_id,
            handle: Some(&opened),
        };
        run_enable(&mut io, mode, image_clean)
    };
    let closed = unsafe { super::rbd_close(Box::into_raw(opened).cast()) };
    if outcome.status == 0 && closed != 0 {
        MirrorEnable::error(closed)
    } else {
        outcome
    }
}

/// Open a just-created image by id for the create path's snapshot enable. The
/// image has no parent and no migration marker yet, so the shared writable
/// open needs no skip flag here.
fn open_internal(contexts: &RadosContextPair, image_id: &[u8]) -> Result<Box<ImageHandle>, c_int> {
    let writer = contexts.duplicate_write_pair().map_err(context_errno)?;
    let reader = contexts.duplicate_metadata_pair().map_err(context_errno)?;
    super::write::open_with_pairs(writer, Some(reader), image_id, None, true)
}

/// Best-effort mirror enable for a pool in JOURNAL mode after the JOURNALING
/// feature was enabled on the image. An existing enabled JOURNAL record is a
/// no-op; the caller logs a failure instead of failing the feature toggle.
pub(crate) fn enable_journal_mirror(contexts: &RadosContextPair, image_id: &[u8]) -> c_int {
    let outcome = enable_image(contexts, image_id, None, MODE_JOURNAL, false);
    debug_assert!(
        outcome.snapshot_id.is_none(),
        "journal mode creates no mirror snapshot"
    );
    outcome.status
}

/// C1-C3 of create-lifecycle.md "Clone": the mode a clone's mirror step
/// enables after the parent attach and the metadata copy, or `None` when the
/// clone has no mirror step. The pool mode is read only for a JOURNALING child
/// without the explicit option; a read failure fails the clone.
pub(crate) fn clone_mirror_mode(
    explicit: Option<u64>,
    journaling: bool,
    read_pool_mode: impl FnOnce() -> Result<u32, c_int>,
) -> Result<Option<u64>, c_int> {
    if let Some(mode) = explicit {
        return Ok(Some(mode));
    }
    if !journaling {
        return Ok(None);
    }
    match read_pool_mode()? {
        mirror_pool::MODE_POOL => Ok(Some(MODE_JOURNAL as u64)),
        _ => Ok(None),
    }
}

/// The mirror step of a clone or a deep copy with a parent: the child was
/// created with the internal skip flag, so this is its only enable (C1-C3).
/// The snapshot branch opens the child internally and closes it again (C4);
/// the journal branch needs the journal that stage 9 created.
pub(crate) fn enable_clone_mirror(
    contexts: &RadosContextPair,
    image_id: &[u8],
    explicit: Option<u64>,
    journaling: bool,
) -> c_int {
    match clone_mirror_mode(explicit, journaling, || {
        mirror_pool::read_mirror_mode(contexts)
    }) {
        Ok(Some(mode)) => enable_image(contexts, image_id, None, mode as i32, true).status,
        Ok(None) => 0,
        Err(status) => status,
    }
}

/// Pool watcher message from the pinned MirroringWatcher wire contract.
fn image_state_notification(
    image_id: &[u8],
    global_id: &[u8],
    state: u32,
) -> Result<Vec<u8>, c_int> {
    let mut body = Vec::new();
    body.extend_from_slice(&1u32.to_le_bytes()); // IMAGE_UPDATED
    body.extend_from_slice(&state.to_le_bytes());
    body.extend_from_slice(&enc_string_input(image_id)?);
    body.extend_from_slice(&enc_string_input(global_id)?);
    let len = u32::try_from(body.len()).map_err(|_| -libc::E2BIG)?;
    let mut message = vec![1, 1];
    message.extend_from_slice(&len.to_le_bytes());
    message.extend_from_slice(&body);
    Ok(message)
}

fn notify_image_state(contexts: &RadosContextPair, image_id: &[u8], global_id: &[u8], state: u32) {
    let status = match image_state_notification(image_id, global_id, state) {
        Ok(payload) => contexts.notify_metadata_object(MIRROR_OBJECT, &payload, 5_000),
        Err(status) => status,
    };
    if status != 0 {
        diag!("WARNING RBD mirror state notification failed (state={state}, status={status})");
    }
}

/// P7e: retire every mirror-namespace snapshot, oldest first (the observed
/// list is newest-first, the spec's order is ascending ID), and keep the FIRST
/// failure. `-ENOENT` per snapshot is success. Stock returns the status of
/// whichever callback ran last; that defect is not copied.
fn retire_mirror_snapshots(
    snapshots: &[SnapEntry],
    mut retire: impl FnMut(&SnapshotNamespace, &[u8]) -> c_int,
) -> c_int {
    let mut failure = 0;
    for (_, namespace, name) in snapshots.iter().rev() {
        if !matches!(namespace, SnapshotNamespace::Mirror { .. }) {
            continue;
        }
        let status = retire(namespace, name);
        if status != 0 && status != -libc::ENOENT && failure == 0 {
            failure = status;
        }
    }
    failure
}

/// Internal removal/trash disable. Unlike the public API this neither checks
/// pool mirror mode nor removes the journal feature/storage or image metadata.
/// Failed cleanup retains DISABLING so another invocation resumes its work.
pub(super) fn disable_for_removal(
    contexts: &RadosContextPair,
    image_id: &[u8],
    force: bool,
    remove: bool,
) -> c_int {
    disable_for_removal_with(contexts, image_id, force, remove, |namespace, name| {
        let target = [(name.to_vec(), namespace.clone())];
        match crate::snapshot_remove::remove_with_temporary_owner(
            contexts,
            image_id,
            &target,
            &mut Vec::new(),
        ) {
            Ok(statuses) => statuses.first().copied().unwrap_or(-libc::EIO),
            Err(status) => status,
        }
    })
}

fn disable_needs_promotion(promotion: PromotionState, force: bool) -> Result<bool, c_int> {
    let primary = matches!(promotion, PromotionState::Primary | PromotionState::Unknown);
    if !primary && !force {
        Err(-libc::EINVAL)
    } else {
        Ok(!primary)
    }
}

/// The snapshot callback must execute full snapshot retirement under the
/// caller's retained ownership, or obtain temporary ownership when none exists.
pub(super) fn disable_for_removal_with(
    contexts: &RadosContextPair,
    image_id: &[u8],
    force: bool,
    remove: bool,
    retire_snapshot: impl FnMut(&SnapshotNamespace, &[u8]) -> c_int,
) -> c_int {
    disable_for_removal_with_callbacks(
        contexts,
        image_id,
        force,
        remove,
        retire_snapshot,
        |record| {
            super::mirror_image_promote::promote_for_disable(
                contexts,
                image_id,
                &record.global_image_id,
                record.mode,
            )
        },
    )
}

pub(super) fn disable_for_removal_with_callbacks(
    contexts: &RadosContextPair,
    image_id: &[u8],
    force: bool,
    remove: bool,
    mut retire_snapshot: impl FnMut(&SnapshotNamespace, &[u8]) -> c_int,
    mut promote: impl FnMut(&MirrorImageRecord) -> c_int,
) -> c_int {
    let record = match get_mirror_record(contexts, image_id) {
        Ok(Some(record)) => record,
        Ok(None) => return 0,
        Err(status) => return status,
    };
    let promotion = match record.mode {
        MODE_JOURNAL => journal_promotion(contexts, image_id),
        MODE_SNAPSHOT => snapshot_promotion(contexts, image_id, record.state),
        _ => return -libc::EOPNOTSUPP,
    };
    let needs_promotion =
        match promotion.and_then(|promotion| disable_needs_promotion(promotion, force)) {
            Ok(needed) => needed,
            Err(status) => return status,
        };
    if record.state != STATE_DISABLING {
        let status = set_mirror_image(
            contexts,
            image_id,
            &record.global_image_id,
            record.mode,
            STATE_DISABLING,
        );
        if status != 0 {
            return status;
        }
        notify_image_state(
            contexts,
            image_id,
            &record.global_image_id,
            STATE_DISABLING as u32,
        );
    }
    if needs_promotion {
        let status = promote(&record);
        if status != 0 {
            return status;
        }
    }
    if record.mode == MODE_SNAPSHOT {
        let (_, snapshots) = match observe_snapshots(contexts, image_id) {
            Ok(snapshots) => snapshots,
            Err(status) => return status,
        };
        // P7e: attempt every mirror snapshot and keep the first failure; any
        // failure skips the record removal and is returned.
        let status = retire_mirror_snapshots(&snapshots, &mut retire_snapshot);
        if status != 0 {
            return status;
        }
    } else {
        // A completed batch does not prove the journal client set is empty:
        // another peer can have registered while this batch was retired.
        loop {
            let mut peers = false;
            let result = visit_journal_clients(contexts, image_id, |client| {
                let JournalClientData::MirrorPeer { sync_points, .. } = client.data else {
                    return Ok(());
                };
                peers = true;
                for point in sync_points {
                    let status = retire_snapshot(&point.namespace, point.name);
                    if status != 0 && status != -libc::ENOENT {
                        return Err(status);
                    }
                }
                let status = journal_client_unregister(contexts, image_id, client.id);
                if status != 0 && status != -libc::ENOENT {
                    return Err(status);
                }
                Ok(())
            });
            if let Err(status) = result {
                return status;
            }
            if !peers {
                break;
            }
        }
        if !remove {
            return 0;
        }
    }
    let status = remove_mirror_image(contexts, image_id);
    if status != 0 && status != -libc::ENOENT {
        return status;
    }
    notify_image_state(contexts, image_id, &record.global_image_id, STATE_DISABLED);
    0
}

/// The JOURNALING feature-disable mirror-stage decision (spec "JOURNALING
/// feature-disable mirror stage"): the only veto is pool mode IMAGE with an
/// ENABLED journal-mode record; a SNAPSHOT-mode record skips the mirror
/// disable; every other case (POOL/DISABLED mode, an absent record, or a
/// non-ENABLED journal record) runs the internal mirror disable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MirrorStageDecision {
    /// IMAGE + ENABLED + JOURNAL: `-EINVAL`, nothing changes.
    Veto,
    /// SNAPSHOT mode: no mirror disable.
    Skip,
    /// Everything else: internal mirror disable (force=false, remove=true).
    Disable,
}

pub(super) fn mirror_stage_decision(
    pool_mode: u32,
    record: Option<&MirrorImageRecord>,
) -> MirrorStageDecision {
    if pool_mode != POOL_MODE_IMAGE {
        return MirrorStageDecision::Disable;
    }
    match record {
        Some(record) if record.state == STATE_ENABLED && record.mode == MODE_JOURNAL => {
            MirrorStageDecision::Veto
        }
        Some(record) if record.mode == MODE_SNAPSHOT => MirrorStageDecision::Skip,
        _ => MirrorStageDecision::Disable,
    }
}

/// The JOURNALING feature-disable mirror stage (spec "JOURNALING feature-disable
/// mirror stage"): read the pool mirror mode (a missing `rbd_mirroring` object
/// is DISABLED), the mirror
/// record (IMAGE mode only; `-ENOENT` leaves the default journal/DISABLING
/// record), apply the veto, then run the internal mirror disable (force=false,
/// remove=true) whose failures are logged and ignored. A veto, a pool-mode read
/// error, or a record read error changes nothing: the journal session stays
/// open and the feature bit is untouched.
pub(crate) fn journal_disable_mirror_stage(
    contexts: &RadosContextPair,
    image_id: &[u8],
    retire_snapshot: impl FnMut(&SnapshotNamespace, &[u8]) -> c_int,
) -> c_int {
    let pool_mode = match mirror_pool::read_mirror_mode(contexts) {
        Ok(mode) => mode,
        Err(status) => return status,
    };
    let record = if pool_mode == POOL_MODE_IMAGE {
        match get_mirror_record(contexts, image_id) {
            Ok(record) => record,
            Err(status) => return status,
        }
    } else {
        None
    };
    match mirror_stage_decision(pool_mode, record.as_ref()) {
        MirrorStageDecision::Veto => return -libc::EINVAL,
        MirrorStageDecision::Skip => return 0,
        MirrorStageDecision::Disable => {}
    }
    let status = disable_for_removal_with(contexts, image_id, false, true, retire_snapshot);
    if status != 0 {
        diag!(
            "WARNING RBD mirror disable during journal feature disable image={} status={status}",
            String::from_utf8_lossy(image_id)
        );
    }
    0
}

/// Retire under the caller's actual writer; opening another owner while this
/// writer holds exclusive ownership would wait on its own lock policy.
fn retire_handle_snapshot(
    handle: &ImageHandle,
    namespace: &SnapshotNamespace,
    name: &[u8],
) -> c_int {
    let writer = match handle.admin_writer(super::AdminOp::SnapRemove) {
        Ok(writer) => writer,
        Err(status) => return status,
    };
    match crate::snapshot_remove::remove(
        writer,
        crate::snapshot_remove::Target::NamespaceName(name, namespace),
    ) {
        Ok(update) => update.finish(|| handle.notify_committed_update()),
        Err(status) => status,
    }
}

/// The durable steps of one public disable (P2-P9 of the spec's "Public
/// disable order"). The fake-provider tests drive the P-step order and every
/// crash row through this seam; [`RadosMirrorDisable`] is the real provider.
pub(super) trait MirrorDisableIo {
    /// P2: the pool mirror mode.
    fn pool_mode(&mut self) -> Result<u32, c_int>;
    /// P3: the image's mirror record (`None` when it is absent).
    fn mirror_record(&mut self) -> Result<Option<MirrorImageRecord>, c_int>;
    /// P3 absent record: resume leftover journal storage through the ordinary
    /// feature path; `0` when JOURNALING is already clear.
    fn resume_journal_cleanup(&mut self) -> c_int;
    /// P4/P8: write the record with `state` (same mode and global ID). P4
    /// sends no pool notification.
    fn write_state(&mut self, state: i32) -> c_int;
    /// P5: the mirrored-child check; `Err` is the returned errno.
    fn children(&mut self) -> Result<(), c_int>;
    /// P6: lift the NON_PRIMARY read-only contribution and refresh.
    fn lift_non_primary(&mut self) -> Result<(), c_int>;
    /// P6: remove the pool-UUID image-meta key (absent key is success).
    fn remove_image_meta_key(&mut self) -> Result<(), c_int>;
    /// P7: the shared internal disable (`force`, `remove=true`).
    fn internal_disable(&mut self, force: bool) -> c_int;
    /// P7 success: the NON_PRIMARY contribution stays lifted (stock).
    fn keep_non_primary_lifted(&mut self);
    /// P8: restore the NON_PRIMARY contribution and re-derive the state.
    fn restore_non_primary(&mut self);
    /// P9: `update_features(JOURNALING, false)` through the feature path.
    fn feature_disable(&mut self) -> c_int;
}

/// P2-P9: the one public disable implementation.
fn run_disable(io: &mut impl MirrorDisableIo, force: bool) -> c_int {
    // P2: only a pool in IMAGE mode disables.
    match io.pool_mode() {
        Ok(POOL_MODE_IMAGE) => {}
        Ok(_) => return -libc::EINVAL,
        Err(status) => return status,
    }
    // P3: an absent record is success, plus our resume of leftover JOURNALING.
    let record = match io.mirror_record() {
        Ok(Some(record)) => record,
        Ok(None) => return io.resume_journal_cleanup(),
        Err(status) => return status,
    };
    // P4: persist DISABLING; no pool notification at this step.
    let status = io.write_state(STATE_DISABLING);
    if status != 0 {
        return status;
    }
    // P5: a mirrored child blocks.
    if let Err(status) = io.children() {
        return rollback_disable(io, status);
    }
    // P6 (snapshot mode only): lift the read-only contribution, then remove
    // the image-meta key through the ordinary metadata-remove path.
    if record.mode == MODE_SNAPSHOT {
        if let Err(status) = io.lift_non_primary() {
            return rollback_disable(io, status);
        }
        if let Err(status) = io.remove_image_meta_key() {
            return rollback_disable(io, status);
        }
    }
    // P7: the shared internal disable.
    let status = io.internal_disable(force);
    if status != 0 {
        return rollback_disable(io, status);
    }
    io.keep_non_primary_lifted();
    // P9: the journal feature stage (journal mode only; the record is already
    // gone, so its mirror stage has no second disable to run).
    if record.mode == MODE_JOURNAL {
        io.feature_disable()
    } else {
        0
    }
}

/// P8: restore the NON_PRIMARY contribution, write the record back with state
/// ENABLED (no notification) and return the original error.
fn rollback_disable(io: &mut impl MirrorDisableIo, status: c_int) -> c_int {
    io.restore_non_primary();
    let rollback = io.write_state(STATE_ENABLED);
    if rollback != 0 {
        diag!("WARNING RBD mirror disable rollback failed ({rollback})");
    }
    status
}

/// P9 on a handle opened read-only by the user (D5): the ordinary feature
/// request cannot run, so stock's `-EROFS` is ignored and the disable reports
/// success with JOURNALING and the journal kept. A writable handle runs the
/// request and returns its result (documented deviation: a failure is returned
/// and the bit stays as repair state).
fn feature_disable_status(has_writer: bool, request: impl FnOnce() -> c_int) -> c_int {
    if has_writer { request() } else { 0 }
}

/// The real P2-P9 steps over the pool classes, the shared internal disable and
/// the caller's image handle.
struct RadosMirrorDisable<'a> {
    handle: &'a ImageHandle,
    /// The public C handle: P6's metadata remove and P9's feature request are
    /// the ordinary entry paths, never a copy of them.
    image: *mut c_void,
    contexts: &'a RadosContextPair,
    image_id: Vec<u8>,
    record: Option<MirrorImageRecord>,
    turn: Option<super::WriteActivityPermit>,
    transition: Option<crate::flat_writer::MirrorTransition>,
}

impl RadosMirrorDisable<'_> {
    /// The disable runs inside one write op. The steps that take their own
    /// write turn (P6's metadata remove, P9's feature request) must not wait
    /// for ours, so the turn is released around them.
    fn release_turn(&mut self) {
        self.turn = None;
    }

    fn acquire_turn(&mut self) -> Result<(), c_int> {
        if self.turn.is_none() {
            let turn = self.handle.activity.reserve_write()?;
            turn.wait_turn();
            self.turn = Some(turn);
        }
        Ok(())
    }

    fn head_features(&self) -> Result<u64, c_int> {
        let mut pair = self
            .contexts
            .duplicate_metadata_pair()
            .map_err(context_errno)?;
        let observed = pair
            .observe_read_only_head_by_id_allocated(self.image_id.clone())
            .map_err(head_errno)?;
        Ok(observed.head.header().features)
    }
}

impl MirrorDisableIo for RadosMirrorDisable<'_> {
    fn pool_mode(&mut self) -> Result<u32, c_int> {
        mirror_pool::read_mirror_mode(self.contexts)
    }

    fn mirror_record(&mut self) -> Result<Option<MirrorImageRecord>, c_int> {
        let record = get_mirror_record(self.contexts, &self.image_id)?;
        self.record = record.clone();
        Ok(record)
    }

    fn resume_journal_cleanup(&mut self) -> c_int {
        // The public disable transition removes the mirror record before
        // deleting journal storage. If that cleanup failed, JOURNALING stays
        // set and a later disable must resume the cleanup instead of treating
        // the absent record as a completed no-op.
        let features = match self.head_features() {
            Ok(features) => features,
            Err(status) => return status,
        };
        if features & FEATURE_JOURNALING == 0 {
            return 0;
        }
        let status = self.feature_disable();
        if status != 0 {
            return status;
        }
        let notified = self.contexts.notify_image_update(&self.image_id);
        if notified != 0 && notified != -libc::ENOENT {
            diag!(
                "WARNING MIRROR JOURNAL CLEANUP NOTIFY image={} status={notified}",
                String::from_utf8_lossy(&self.image_id)
            );
        }
        0
    }

    fn write_state(&mut self, state: i32) -> c_int {
        let Some(record) = self.record.as_ref() else {
            return -libc::EINVAL;
        };
        set_mirror_image(
            self.contexts,
            &self.image_id,
            &record.global_image_id,
            record.mode,
            state,
        )
    }

    fn children(&mut self) -> Result<(), c_int> {
        let features = self.head_features()?;
        let status = check_mirrored_children(self.contexts, &self.image_id, features);
        if status == 0 { Ok(()) } else { Err(status) }
    }

    fn lift_non_primary(&mut self) -> Result<(), c_int> {
        // A user read-only handle has no writer: stock's -EROFS comes from P6's
        // metadata remove instead (D5).
        let Some(writer) = self.handle.writer.as_ref() else {
            return Ok(());
        };
        self.transition = Some(crate::flat_writer::MirrorTransition::begin(writer)?);
        Ok(())
    }

    fn remove_image_meta_key(&mut self) -> Result<(), c_int> {
        let uuid = pool_mirror_uuid(self.contexts)?;
        let mut key = b".rbd_mirror.".to_vec();
        key.extend_from_slice(&uuid);
        self.release_turn();
        let status = unsafe { super::metadata::metadata_remove_bytes(self.image, &key) };
        self.acquire_turn()?;
        // The ordinary metadata-remove path reports an absent key; P6 treats it
        // as success.
        if status == 0 || status == -libc::ENOENT {
            Ok(())
        } else {
            Err(status)
        }
    }

    fn internal_disable(&mut self, force: bool) -> c_int {
        let contexts = self.contexts;
        let handle = self.handle;
        let image_id = self.image_id.clone();
        disable_for_removal_with_callbacks(
            contexts,
            &image_id,
            force,
            true,
            |namespace, name| retire_handle_snapshot(handle, namespace, name),
            |record| match record.mode {
                MODE_JOURNAL => super::mirror_image_promote::promote_for_disable(
                    contexts,
                    &image_id,
                    &record.global_image_id,
                    record.mode,
                ),
                MODE_SNAPSHOT => super::mirror_image_promote::snapshot_promote(
                    handle,
                    contexts,
                    &image_id,
                    &record.global_image_id,
                    false,
                    true,
                ),
                _ => -libc::EOPNOTSUPP,
            },
        )
    }

    fn keep_non_primary_lifted(&mut self) {
        if let Some(transition) = self.transition.take() {
            transition.keep();
        }
    }

    fn restore_non_primary(&mut self) {
        drop(self.transition.take());
    }

    fn feature_disable(&mut self) -> c_int {
        #[cfg(feature = "lab-diagnostics")]
        if LAB_FAIL_NEXT_JOURNAL_CLEANUP.swap(false, std::sync::atomic::Ordering::AcqRel) {
            return -libc::EIO;
        }
        let has_writer = self.handle.writer.is_some();
        self.release_turn();
        let image = self.image;
        feature_disable_status(has_writer, || {
            update_features_request(image, FEATURE_JOURNALING, false)
        })
    }
}

/// Public disable: the pool policy, child validation, image metadata and
/// journal feature cleanup around the shared internal disable lifecycle
/// (P2-P9 of the spec's "Public disable order").
fn disable_impl(
    handle: &ImageHandle,
    image: *mut c_void,
    force: bool,
    turn: super::WriteActivityPermit,
) -> c_int {
    let mut io = RadosMirrorDisable {
        handle,
        image,
        contexts: &handle._contexts,
        image_id: handle.observed.image_id.clone(),
        record: None,
        turn: Some(turn),
        transition: None,
    };
    run_disable(&mut io, force)
}

/// Fail the next journal removal in the mirror-disable path.
#[cfg(feature = "lab-diagnostics")]
#[unsafe(no_mangle)]
pub extern "C" fn rbd_lab_fail_next_journal_cleanup() {
    LAB_FAIL_NEXT_JOURNAL_CLEANUP.store(true, std::sync::atomic::Ordering::Release);
}

/// Read the pool mirror UUID through `mirror_uuid_get`.
fn pool_mirror_uuid(contexts: &RadosContextPair) -> Result<Vec<u8>, c_int> {
    let reply = contexts
        .read_class_object_in(MIRROR_OBJECT, c"rbd", c"mirror_uuid_get", &[])
        .map_err(read_errno)?;
    let mut rest = reply.as_slice();
    let uuid = dec(&mut rest)?;
    if !rest.is_empty() {
        return Err(-libc::EIO);
    }
    Ok(uuid)
}

/// Open a writable handle and run the pinned enable algorithm.
fn enable2_impl_with_parent_policy(image: *mut c_void, mode: i32, relax: bool) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    // The journal and snapshot modes answer different stock errnos on a
    // format-1 head (WP-5 S9), so each has its own admission row.
    let admission = if mode == MODE_SNAPSHOT {
        super::AdminOp::MirrorImageEnableSnapshot
    } else {
        super::AdminOp::MirrorImageEnableJournal
    };
    if let Err(status) = handle.admin_writer(admission) {
        return status;
    }
    // A selected snapshot view is not writable: re-dispatch on it so the
    // pinned `-EROFS` comes from the view's own handle.
    if let Some(selected) = handle.selected_view() {
        return enable2_impl_with_parent_policy(
            Arc::as_ptr(&selected).cast_mut().cast(),
            mode,
            relax,
        );
    }
    enable_impl(handle, mode, relax, image)
}

pub(super) fn enable_pool_journal_image(image: *mut c_void) -> c_int {
    enable2_impl_with_parent_policy(image, MODE_JOURNAL, true)
}

/// Open a writable handle and run the pinned disable algorithm.
fn disable_impl_entry(image: *mut c_void, force: bool) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    // P1 has no up-front read-only test (D5): a handle opened read-only by the
    // user runs P4-P7 and ends at P6's `-EROFS` (snapshot) or completes with
    // JOURNALING and the journal kept (journal). Only a writable head still
    // answers its format-1 admission.
    if let Some(writer) = handle.writer.as_ref()
        && let Err(status) = writer
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .admin_admission(super::AdminOp::MirrorImageDisable)
    {
        return status;
    }
    let turn = match handle.activity.reserve_write() {
        Ok(turn) => turn,
        Err(status) => return status,
    };
    turn.wait_turn();
    if let Some(selected) = handle.selected_view() {
        return disable_impl_entry(Arc::as_ptr(&selected).cast_mut().cast(), force);
    }
    disable_impl(handle, image, force, turn)
}

/// Enable journal-mode mirroring of an opened image.
///
/// # Safety
/// `image` is a live, writable image handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_image_enable(image: *mut c_void) -> c_int {
    enable2_impl_with_parent_policy(image, MODE_JOURNAL, false)
}

/// Enable mirroring of an opened image in the given mode.
///
/// # Safety
/// `image` is a live, writable image handle and `mode` is a pinned
/// `rbd_mirror_image_mode_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_image_enable2(image: *mut c_void, mode: c_int) -> c_int {
    if !matches!(mode, MODE_JOURNAL | MODE_SNAPSHOT) {
        return -libc::EINVAL;
    }
    enable2_impl_with_parent_policy(image, mode, false)
}

/// Disable mirroring of an opened image.
///
/// # Safety
/// `image` is a live, writable image handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_image_disable(image: *mut c_void, force: bool) -> c_int {
    disable_impl_entry(image, force)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mirror_state_notification_targets_the_pool_watcher_wire_contract() {
        let payload = image_state_notification(b"image", b"global", 2).unwrap();
        assert_eq!(&payload[..6], &[1, 1, 27, 0, 0, 0]);
        assert_eq!(&payload[6..10], &1u32.to_le_bytes());
        assert_eq!(&payload[10..14], &2u32.to_le_bytes());
        assert_eq!(&payload[14..18], &5u32.to_le_bytes());
        assert_eq!(&payload[18..23], b"image");
        assert_eq!(&payload[23..27], &6u32.to_le_bytes());
        assert_eq!(&payload[27..], b"global");
    }

    #[test]
    fn internal_disable_role_gate_checks_every_mode_and_force_combination() {
        for mode in [MODE_JOURNAL, MODE_SNAPSHOT] {
            for promotion in [
                PromotionState::Primary,
                PromotionState::Unknown,
                PromotionState::NonPrimary,
                PromotionState::Orphan,
            ] {
                for force in [false, true] {
                    let primary =
                        matches!(promotion, PromotionState::Primary | PromotionState::Unknown);
                    let expected = if primary {
                        Ok(false)
                    } else if force {
                        Ok(true)
                    } else {
                        Err(-libc::EINVAL)
                    };
                    assert_eq!(
                        disable_needs_promotion(promotion, force),
                        expected,
                        "mode={mode} role={promotion:?} force={force}"
                    );
                }
            }
        }
    }

    fn mirror_record(mode: i32, state: i32) -> MirrorImageRecord {
        MirrorImageRecord {
            mode,
            global_image_id: vec![1, 2, 3],
            state,
        }
    }

    /// Pinned `MirrorImageState::CREATING`.
    const STATE_CREATING: i32 = 3;

    #[test]
    fn mirror_stage_vetoes_only_an_enabled_journal_record_in_image_mode() {
        // The only veto: pool mode IMAGE + record ENABLED + record JOURNAL.
        assert_eq!(
            mirror_stage_decision(
                POOL_MODE_IMAGE,
                Some(&mirror_record(MODE_JOURNAL, STATE_ENABLED)),
            ),
            MirrorStageDecision::Veto
        );
        // An enabled SNAPSHOT record never vetoes.
        assert_eq!(
            mirror_stage_decision(
                POOL_MODE_IMAGE,
                Some(&mirror_record(MODE_SNAPSHOT, STATE_ENABLED)),
            ),
            MirrorStageDecision::Skip
        );
    }

    #[test]
    fn mirror_stage_skips_the_disable_for_a_snapshot_record() {
        // SNAPSHOT mode (only reachable in IMAGE mode): skip the mirror
        // disable, whatever the record state.
        for state in [
            STATE_DISABLING,
            STATE_ENABLED,
            STATE_DISABLED as i32,
            STATE_CREATING,
        ] {
            assert_eq!(
                mirror_stage_decision(POOL_MODE_IMAGE, Some(&mirror_record(MODE_SNAPSHOT, state))),
                MirrorStageDecision::Skip
            );
        }
    }

    #[test]
    fn mirror_stage_runs_the_disable_outside_image_mode() {
        // DISABLED, POOL and INIT_ONLY modes: the record is not read, the
        // internal mirror disable runs.
        for mode in [
            mirror_pool::MODE_DISABLED,
            mirror_pool::MODE_POOL,
            mirror_pool::MODE_INIT_ONLY,
        ] {
            assert_eq!(
                mirror_stage_decision(mode, None),
                MirrorStageDecision::Disable
            );
        }
    }

    #[test]
    fn mirror_stage_never_vetoes_a_non_enabled_journal_record() {
        // An absent record (default journal/DISABLING) and CREATING/DISABLING/
        // DISABLED journal records in IMAGE mode run the disable.
        for state in [STATE_DISABLING, STATE_DISABLED as i32, STATE_CREATING] {
            assert_eq!(
                mirror_stage_decision(POOL_MODE_IMAGE, Some(&mirror_record(MODE_JOURNAL, state)),),
                MirrorStageDecision::Disable
            );
        }
        assert_eq!(
            mirror_stage_decision(POOL_MODE_IMAGE, None),
            MirrorStageDecision::Disable
        );
    }

    /// One `MirrorPeer` record: `direction` `None` encodes the version-1 body
    /// (no direction, mirror UUID or timestamp).
    fn peer_record(struct_v: u8, uuid: &[u8], direction: Option<u8>) -> Vec<u8> {
        let mut body = Vec::new();
        for field in [uuid, b"site", b"client"] {
            body.extend_from_slice(&(field.len() as u32).to_le_bytes());
            body.extend_from_slice(field);
        }
        body.extend_from_slice(&(-1i64).to_le_bytes());
        if let Some(direction) = direction {
            body.push(direction);
            body.extend_from_slice(&0u32.to_le_bytes()); // mirror UUID
            body.extend_from_slice(&[0u8; 8]); // last seen (sec, nsec)
        }
        let mut record = vec![struct_v, 1];
        record.extend_from_slice(&(body.len() as u32).to_le_bytes());
        record.extend_from_slice(&body);
        record
    }

    /// A peer list is bounded by its reply bytes. A version-1 record carries no
    /// direction on the wire, so it is two-way (`RX_TX`) and stays in the peer
    /// set of a primary/demoted mirror snapshot; a version-2 `RX` peer does not.
    #[test]
    fn a_version_one_peer_record_is_two_way_and_transmits() {
        let unbounded_count = u32::MAX.to_le_bytes();
        let mut unbounded = unbounded_count.as_slice();
        assert_eq!(
            mirror_pool::dec_peer_records(&mut unbounded),
            Err(-libc::EIO)
        );
        let empty_count = 0u32.to_le_bytes();
        let mut empty = empty_count.as_slice();
        assert!(transmit_peer_uuids(mirror_pool::dec_peer_records(&mut empty).unwrap()).is_empty());

        let mut reply = 2u32.to_le_bytes().to_vec();
        reply.extend_from_slice(&peer_record(1, b"v1-peer", None));
        reply.extend_from_slice(&peer_record(2, b"rx-peer", Some(mirror_pool::DIR_RX)));
        let mut rest = reply.as_slice();
        let records = mirror_pool::dec_peer_records(&mut rest).unwrap();
        assert!(rest.is_empty());
        assert_eq!(records[0].direction, mirror_pool::DIR_RX_TX);
        assert_eq!(
            transmit_peer_uuids(records),
            vec![b"v1-peer".to_vec()],
            "the v1 peer transmits, the RX-only v2 peer does not"
        );
    }

    #[test]
    fn journal_data_names_use_decimal_pool_identity() {
        assert_eq!(journal_data_prefix(17, b"abc"), b"journal_data.17.abc.");
    }

    #[test]
    fn journal_retirement_preserves_namespace_only_for_header_pool() {
        assert_eq!(
            journal_data_location(17, b"images", -1),
            (17, &b"images"[..])
        );
        assert_eq!(
            journal_data_location(17, b"images", 17),
            (17, &b"images"[..])
        );
        assert_eq!(journal_data_location(17, b"images", 23), (23, &b""[..]));
    }

    fn removal_metadata(
        order: u8,
        width: u8,
        pool: i64,
        minimum: u64,
        active: u64,
    ) -> Result<JournalRemovalMetadata, c_int> {
        read_journal_removal_metadata(|method| {
            Ok(match method.to_bytes() {
                b"get_order" => vec![order],
                b"get_splay_width" => vec![width],
                b"get_pool_id" => pool.to_le_bytes().to_vec(),
                b"get_minimum_set" => minimum.to_le_bytes().to_vec(),
                b"get_active_set" => active.to_le_bytes().to_vec(),
                _ => panic!("removal must not replay journal: {method:?}"),
            })
        })
    }

    #[test]
    fn journal_retirement_metadata_refuses_invalid_ranges_and_truncated_replies() {
        for (order, width, minimum, active) in [(24, 0, 0, 0), (24, 4, 2, 1), (24, 4, 0, u64::MAX)]
        {
            assert_eq!(
                removal_metadata(order, width, -1, minimum, active),
                Err(-libc::EBADMSG)
            );
        }
        assert_eq!(
            read_journal_removal_metadata(|_| Ok(Vec::new())),
            Err(-libc::EBADMSG)
        );
        assert_eq!(
            read_journal_removal_metadata(|_| Err(-libc::EACCES)),
            Err(-libc::EACCES)
        );
        for order in [0, 11, 27, 255] {
            assert!(removal_metadata(order, 4, -1, 0, 0).is_ok());
        }
    }

    #[test]
    fn journal_retirement_visits_all_members_including_active_set_and_missing_objects() {
        let metadata = removal_metadata(24, 4, 23, 2, 3).unwrap();
        let mut names = Vec::new();
        assert_eq!(
            remove_journal_data_objects(17, b"image", metadata, |name| {
                names.push(name.to_bytes().to_vec());
                -libc::ENOENT
            }),
            Ok(())
        );
        assert_eq!(names.len(), 8);
        assert_eq!(names.first().unwrap(), b"journal_data.17.image.8");
        assert_eq!(names.last().unwrap(), b"journal_data.17.image.15");
        let metadata = removal_metadata(24, 1, -1, u64::MAX, u64::MAX).unwrap();
        let mut calls = 0;
        assert_eq!(
            remove_journal_data_objects(17, b"image", metadata, |_| {
                calls += 1;
                0
            }),
            Ok(())
        );
        assert_eq!(calls, 1);
    }

    #[test]
    fn interrupted_journal_retirement_keeps_header_then_converges_without_replay() {
        use std::cell::{Cell, RefCell};
        use std::collections::BTreeMap;

        // Malformed entry bytes are immaterial: removal addresses objects,
        // never decodes journal records or attempts to replay them.
        let objects = RefCell::new(BTreeMap::from([
            (b"journal_data.17.image.0".to_vec(), vec![0xff, 0x00]),
            (b"journal_data.17.image.1".to_vec(), vec![0x01]),
        ]));
        let header_present = Cell::new(true);
        let interrupt = Cell::new(true);
        let header_deletes = Cell::new(0);
        let metadata = removal_metadata(24, 2, -1, 0, 0).unwrap();
        let attempt = || {
            retire_journal_storage(
                || {
                    remove_journal_data_objects(17, b"image", metadata, |name| {
                        let existed = objects.borrow_mut().remove(name.to_bytes()).is_some();
                        if interrupt.replace(false) {
                            return -libc::EIO;
                        }
                        if existed { 0 } else { -libc::ENOENT }
                    })
                },
                || {
                    assert!(objects.borrow().is_empty());
                    header_present.set(false);
                    header_deletes.set(header_deletes.get() + 1);
                    0
                },
            )
        };
        assert_eq!(attempt(), -libc::EIO);
        assert!(header_present.get());
        assert_eq!(header_deletes.get(), 0);
        assert_eq!(objects.borrow().len(), 1);
        assert_eq!(attempt(), 0);
        assert!(!header_present.get());
        assert!(objects.borrow().is_empty());
        assert_eq!(header_deletes.get(), 1);
    }

    #[test]
    fn journal_header_delete_error_is_returned_after_data_retirement() {
        let data_gone = std::cell::Cell::new(false);
        assert_eq!(
            retire_journal_storage(
                || {
                    data_gone.set(true);
                    Ok(())
                },
                || {
                    assert!(data_gone.get());
                    -libc::EPERM
                },
            ),
            -libc::EPERM
        );
    }

    #[test]
    fn enable_rejects_a_missing_image() {
        assert_eq!(
            unsafe { rbd_mirror_image_enable(ptr::null_mut()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_mirror_image_enable2(ptr::null_mut(), MODE_JOURNAL) },
            -libc::EINVAL
        );
    }

    #[test]
    fn enable2_rejects_an_unknown_mode() {
        assert_eq!(
            unsafe { rbd_mirror_image_enable2(ptr::null_mut(), 7) },
            -libc::EINVAL
        );
    }

    #[test]
    fn disable_rejects_a_missing_image() {
        assert_eq!(
            unsafe { rbd_mirror_image_disable(ptr::null_mut(), false) },
            -libc::EINVAL
        );
    }

    #[test]
    fn head_object_name_uses_the_image_id() {
        assert_eq!(
            head_object_name(b"abcd").unwrap().to_str().unwrap(),
            "rbd_header.abcd"
        );
    }

    #[test]
    fn journal_object_name_uses_the_image_id() {
        assert_eq!(
            journal_object_name(b"abcd").unwrap().to_str().unwrap(),
            "journal.abcd"
        );
    }

    #[test]
    fn mirror_image_set_encodes_the_pinned_record() {
        let input = enc_mirror_image_set(b"img", b"global-1", MODE_JOURNAL, STATE_ENABLED).unwrap();
        // image id string (3 bytes, no NUL)
        assert_eq!(&input[0..4], &3u32.to_le_bytes());
        assert_eq!(&input[4..7], b"img");
        // versioned struct
        assert_eq!(input[7], 2);
        assert_eq!(input[8], 1);
        let body_len = u32::from_le_bytes(input[9..13].try_into().unwrap()) as usize;
        assert_eq!(body_len, (4 + 8) + 2);
        // global id string
        assert_eq!(&input[13..17], &8u32.to_le_bytes());
        assert_eq!(&input[17..25], b"global-1");
        assert_eq!(input[25], STATE_ENABLED as u8);
        assert_eq!(input[26], MODE_JOURNAL as u8);
        assert_eq!(input.len(), 13 + body_len);
    }

    #[test]
    fn journal_omap_pages_follow_more_after_empty_id_and_short_peer_pages() {
        let client = |id: &[u8]| {
            let mut body = enc_string_input(id).unwrap();
            let data = encode_image_client_data(7, false);
            body.extend_from_slice(&(data.len() as u32).to_le_bytes());
            body.extend_from_slice(&data);
            body.extend_from_slice(&[1, 1, 4, 0, 0, 0, 0, 0, 0, 0]);
            body.push(0);
            let mut record = vec![1, 1];
            record.extend_from_slice(&(body.len() as u32).to_le_bytes());
            record.extend_from_slice(&body);
            let mut key = b"client_".to_vec();
            key.extend_from_slice(id);
            (key, record)
        };
        let mut reads = Vec::new();
        let mut visited = Vec::new();
        assert_eq!(
            visit_journal_client_pages(
                |after| {
                    reads.push(after.to_bytes().to_vec());
                    match after.to_bytes() {
                        b"" => Ok((vec![client(b"")], true)),
                        b"client_" => Ok((vec![client(b"a")], true)),
                        b"client_a" => Ok((vec![client(b"b")], false)),
                        _ => panic!("unexpected cursor"),
                    }
                },
                |client| {
                    visited.push(client.id.to_vec());
                    Ok(())
                },
            ),
            Ok(())
        );
        assert_eq!(
            reads,
            vec![b"".to_vec(), b"client_".to_vec(), b"client_a".to_vec()]
        );
        assert_eq!(visited, vec![b"".to_vec(), b"a".to_vec(), b"b".to_vec()]);
        for (key, value) in [
            (b"client_wrong".to_vec(), client(b"a").1),
            (b"client_a\0".to_vec(), client(b"a").1),
            (b"foreign_a".to_vec(), client(b"a").1),
            (b"client_a".to_vec(), vec![1]),
        ] {
            assert_eq!(
                visit_journal_client_pages(
                    |_| Ok((vec![(key.clone(), value.clone())], false)),
                    |_| Ok(())
                ),
                Err(-libc::EBADMSG)
            );
        }
        assert_eq!(
            visit_journal_client_pages(|_| Ok((vec![], true)), |_| Ok(())),
            Err(-libc::EBADMSG)
        );
        assert_eq!(
            visit_journal_client_pages(|_| Ok((vec![client(b"a")], true)), |_| Ok(())),
            Err(-libc::EBADMSG)
        );
        assert_eq!(
            visit_journal_client_pages(|_| Ok((vec![client(b"a")], false)), |_| Err(-libc::EIO)),
            Err(-libc::EIO)
        );
        assert_eq!(
            visit_journal_client_pages(|_| Err(-libc::EACCES), |_| Ok(())),
            Err(-libc::EACCES)
        );
    }

    #[test]
    fn journal_visit_refuses_an_unknown_sync_point_namespace() {
        // A mirror-peer client whose sync point carries an unknown namespace
        // kind is refused with -EOPNOTSUPP by the pinned mirror paths.
        let namespace =
            rustyrbd::encode_snapshot_namespace(&SnapshotNamespace::Unknown(9)).unwrap();
        let mut sync = Vec::new();
        sync.extend_from_slice(&1u32.to_le_bytes());
        sync.extend_from_slice(b"s");
        sync.extend_from_slice(&0u32.to_le_bytes());
        sync.push(0);
        sync.extend_from_slice(&namespace);
        let mut meta_body = Vec::new();
        meta_body.extend_from_slice(&0u32.to_le_bytes()); // image_id empty
        meta_body.extend_from_slice(&0u32.to_le_bytes()); // state
        meta_body.extend_from_slice(&0u64.to_le_bytes()); // sync_object_count
        meta_body.extend_from_slice(&1u32.to_le_bytes()); // one sync point
        meta_body.extend_from_slice(&sync);
        meta_body.extend_from_slice(&0u32.to_le_bytes()); // snap_seqs empty
        let mut data = vec![2u8, 1];
        let mut data_body = 1u32.to_le_bytes().to_vec(); // MIRROR_PEER variant
        data_body.extend_from_slice(&meta_body);
        data.extend_from_slice(&(data_body.len() as u32).to_le_bytes());
        data.extend_from_slice(&data_body);
        let mut client_body = 4u32.to_le_bytes().to_vec();
        client_body.extend_from_slice(b"peer");
        client_body.extend_from_slice(&(data.len() as u32).to_le_bytes());
        client_body.extend_from_slice(&data);
        client_body.extend_from_slice(&[1, 1, 4, 0, 0, 0, 0, 0, 0, 0]);
        client_body.push(0);
        let mut value = vec![1u8, 1];
        value.extend_from_slice(&(client_body.len() as u32).to_le_bytes());
        value.extend_from_slice(&client_body);
        assert_eq!(
            visit_journal_client_pages(
                |_| Ok((vec![(b"client_peer".to_vec(), value.clone())], false)),
                |_| Ok(())
            ),
            Err(-libc::EOPNOTSUPP)
        );
    }

    #[test]
    fn can_create_primary_snapshot_accepts_a_fresh_image() {
        assert!(matches!(
            can_create_primary_snapshot(&[], false, false),
            PrimarySnapshotGate::Allowed { .. }
        ));
    }

    #[test]
    fn can_create_primary_snapshot_rejects_a_non_primary_head() {
        let snaps = vec![(10, mirror_ns(SNAP_STATE_NON_PRIMARY, false), Vec::new())];
        assert!(matches!(
            can_create_primary_snapshot(&snaps, false, false),
            PrimarySnapshotGate::Denied
        ));
        // force alone is not enough: the incomplete head needs a rollback
        // target and none is present.
        assert!(matches!(
            can_create_primary_snapshot(&snaps, false, true),
            PrimarySnapshotGate::Denied
        ));
        // A demoted head without force is denied for the enable and mirror
        // snapshot creation paths.
        let demoted = vec![(10, mirror_ns(SNAP_STATE_PRIMARY_DEMOTED, true), Vec::new())];
        assert!(matches!(
            can_create_primary_snapshot(&demoted, false, false),
            PrimarySnapshotGate::Denied
        ));
    }

    /// The live `mirror-wp8-nonprimary` flip table: stock promotes a locally
    /// demoted image without force, creating the primary mirror snapshot on
    /// top of the demoted one (no orphan, no rollback). The promotion path
    /// marks the image demoted; the enable and create paths do not.
    #[test]
    fn can_create_primary_snapshot_promotes_a_locally_demoted_head() {
        for state in [SNAP_STATE_PRIMARY_DEMOTED, SNAP_STATE_NON_PRIMARY_DEMOTED] {
            let snaps = vec![(10, mirror_ns(state, true), Vec::new())];
            assert!(matches!(
                can_create_primary_snapshot(&snaps, false, false),
                PrimarySnapshotGate::Denied
            ));
            for force in [false, true] {
                assert_eq!(
                    can_create_primary_snapshot(&snaps, true, force),
                    PrimarySnapshotGate::Allowed {
                        requires_orphan: false,
                        rollback_snap_id: NO_SNAP,
                    },
                    "demoted state {state} force {force}"
                );
            }
        }
        // The demoted flag does not turn a remote primary's snapshot into a
        // force-free promotion.
        let remote = vec![(10, mirror_ns(SNAP_STATE_NON_PRIMARY, true), Vec::new())];
        assert!(matches!(
            can_create_primary_snapshot(&remote, true, false),
            PrimarySnapshotGate::Denied
        ));
    }

    #[test]
    fn can_create_primary_snapshot_rolls_back_an_incomplete_head() {
        let snaps = vec![
            (10, mirror_ns(SNAP_STATE_NON_PRIMARY, false), Vec::new()),
            (7, mirror_ns(SNAP_STATE_NON_PRIMARY, true), Vec::new()),
        ];
        assert!(matches!(
            can_create_primary_snapshot(&snaps, false, true),
            PrimarySnapshotGate::Allowed {
                requires_orphan: true,
                rollback_snap_id: 7,
            }
        ));
        // A demoted head with force does not require an orphan snapshot.
        let demoted = vec![(10, mirror_ns(SNAP_STATE_PRIMARY_DEMOTED, true), Vec::new())];
        assert!(matches!(
            can_create_primary_snapshot(&demoted, false, true),
            PrimarySnapshotGate::Allowed {
                requires_orphan: false,
                rollback_snap_id: NO_SNAP,
            }
        ));
    }

    fn mirror_ns(state: u8, complete: bool) -> SnapshotNamespace {
        SnapshotNamespace::Mirror {
            state,
            complete,
            peer_uuids: Vec::new(),
            primary_mirror_uuid: Vec::new(),
            primary_snap_id: 0,
            last_copied_object_number: 0,
            snap_seqs: Vec::new(),
        }
    }

    #[test]
    fn random_mirror_uuid_has_the_dashed_shape() {
        let uuid = random_mirror_uuid().unwrap();
        assert_eq!(uuid.len(), 36);
        assert_eq!(uuid[8], b'-');
        assert_eq!(uuid[13], b'-');
        assert_eq!(uuid[18], b'-');
        assert_eq!(uuid[23], b'-');
    }

    /// A durable-state fake of E1-E4: the record, the journal tag owner, the
    /// primary snapshot and the notification, with one injectable failure per
    /// step.
    #[derive(Clone, Debug)]
    struct FakeEnable {
        record: Option<MirrorImageRecord>,
        record_error: c_int,
        journal: Result<bool, c_int>,
        snapshot: Result<u64, c_int>,
        snapshot_calls: Vec<(Vec<u8>, u64)>,
        record_write: c_int,
        record_writes: Vec<(Vec<u8>, i32)>,
        notifies: Vec<Vec<u8>>,
        events: Vec<&'static str>,
    }

    impl Default for FakeEnable {
        fn default() -> Self {
            Self {
                record: None,
                record_error: 0,
                journal: Ok(true),
                snapshot: Ok(11),
                snapshot_calls: Vec::new(),
                record_write: 0,
                record_writes: Vec::new(),
                notifies: Vec::new(),
                events: Vec::new(),
            }
        }
    }

    impl FakeEnable {
        fn with_record(mode: i32, state: i32) -> Self {
            Self {
                record: Some(MirrorImageRecord {
                    mode,
                    global_image_id: b"existing-global".to_vec(),
                    state,
                }),
                ..Self::default()
            }
        }

        fn mutations(&self) -> usize {
            self.snapshot_calls.len() + self.record_writes.len() + self.notifies.len()
        }
    }

    impl MirrorEnableIo for FakeEnable {
        fn mirror_record(&mut self) -> Result<Option<MirrorImageRecord>, c_int> {
            self.events.push("record");
            if self.record_error != 0 {
                return Err(self.record_error);
            }
            Ok(self.record.clone())
        }

        fn journal_is_primary(&mut self) -> Result<bool, c_int> {
            self.events.push("journal");
            self.journal
        }

        fn create_primary_snapshot(
            &mut self,
            global_id: &[u8],
            clean_since: u64,
        ) -> Result<u64, c_int> {
            self.events.push("snapshot");
            self.snapshot_calls.push((global_id.to_vec(), clean_since));
            self.snapshot
        }

        fn write_enabled_record(&mut self, global_id: &[u8], mode: i32) -> c_int {
            self.events.push("write");
            if self.record_write != 0 {
                return self.record_write;
            }
            self.record_writes.push((global_id.to_vec(), mode));
            0
        }

        fn notify_enabled(&mut self, global_id: &[u8]) {
            self.events.push("notify");
            self.notifies.push(global_id.to_vec());
        }
    }

    /// The fake feature path of the public journal enable: records the
    /// requested mask and returns the injected status.
    fn record_feature_request(features: u64, status: c_int) -> (c_int, Option<u64>) {
        let mut requested = None;
        let outcome = enable_journal_feature(features, |mask| {
            requested = Some(mask);
            status
        });
        (outcome, requested)
    }

    #[test]
    fn journal_feature_request_adds_the_missing_exclusive_lock() {
        // (a) An image without exclusive-lock gets both bits in one request:
        // a bare JOURNALING request is -EINVAL on the feature path.
        assert_eq!(
            record_feature_request(0, 0),
            (0, Some(FEATURE_JOURNALING | FEATURE_EXCLUSIVE_LOCK))
        );
        // The request is what reaches the feature path, and its failure is
        // returned unchanged.
        assert_eq!(
            record_feature_request(0, -libc::EINVAL),
            (
                -libc::EINVAL,
                Some(FEATURE_JOURNALING | FEATURE_EXCLUSIVE_LOCK)
            )
        );
        // Unrelated features never leak into the request.
        assert_eq!(
            record_feature_request(0xfff & !FEATURE_JOURNALING, 0).1,
            Some(FEATURE_JOURNALING)
        );
    }

    #[test]
    fn journal_feature_request_leaves_an_existing_exclusive_lock_alone() {
        // (b) The image already carries exclusive-lock: JOURNALING only.
        assert_eq!(
            record_feature_request(FEATURE_EXCLUSIVE_LOCK, 0),
            (0, Some(FEATURE_JOURNALING))
        );
        assert_eq!(
            record_feature_request(FEATURE_EXCLUSIVE_LOCK | 1 | 8 | 16 | 32, 0).1,
            Some(FEATURE_JOURNALING)
        );
    }

    #[test]
    fn enable_creates_one_primary_snapshot_with_the_caller_clean_point() {
        // A create passes image_clean=true: the snapshot is clean since 0.
        let mut io = FakeEnable::default();
        let outcome = run_enable(&mut io, MODE_SNAPSHOT, true);
        assert_eq!(
            outcome,
            MirrorEnable {
                status: 0,
                snapshot_id: Some(11)
            }
        );
        assert_eq!(io.events, ["record", "snapshot", "write", "notify"]);
        assert_eq!(io.snapshot_calls.len(), 1);
        assert_eq!(io.snapshot_calls[0].1, 0);
        assert_eq!(io.record_writes.len(), 1);
        assert_eq!(io.record_writes[0].1, MODE_SNAPSHOT);
        assert_eq!(io.notifies, vec![io.record_writes[0].0.clone()]);
        let global_id = &io.record_writes[0].0;
        assert_eq!(global_id.len(), 36);
        assert_eq!(global_id[8], b'-');

        // The public enable passes image_clean=false: CEPH_NOSNAP.
        let mut io = FakeEnable::default();
        assert_eq!(run_enable(&mut io, MODE_SNAPSHOT, false).status, 0);
        assert_eq!(io.snapshot_calls[0].1, NO_SNAP);
    }

    #[test]
    fn enable_e1_matrix_never_rewrites_a_record_it_cannot_continue() {
        // Absent: a fresh record is written and the snapshot created.
        let mut io = FakeEnable::default();
        assert_eq!(run_enable(&mut io, MODE_JOURNAL, false).status, 0);
        assert_eq!(io.record_writes.len(), 1);

        // Same mode and ENABLED: success with no further step at all.
        for mode in [MODE_JOURNAL, MODE_SNAPSHOT] {
            let mut io = FakeEnable::with_record(mode, STATE_ENABLED);
            let outcome = run_enable(&mut io, mode, true);
            assert_eq!(outcome, MirrorEnable::default());
            assert_eq!(io.events, ["record"]);
            assert_eq!(io.mutations(), 0);
        }

        // Other mode, and any non-ENABLED state: -EINVAL, nothing written.
        for (mode, state) in [
            (MODE_SNAPSHOT, STATE_ENABLED),
            (MODE_JOURNAL, STATE_DISABLING),
            (MODE_JOURNAL, STATE_DISABLED as i32),
            (MODE_JOURNAL, STATE_CREATING),
            (MODE_SNAPSHOT, STATE_DISABLING),
        ] {
            for requested in [MODE_JOURNAL, MODE_SNAPSHOT] {
                if requested == mode {
                    continue;
                }
                let mut io = FakeEnable::with_record(mode, state);
                assert_eq!(
                    run_enable(&mut io, requested, true),
                    MirrorEnable::error(-libc::EINVAL),
                    "record mode={mode} state={state} requested={requested}"
                );
                assert_eq!(io.mutations(), 0);
            }
        }

        // A record read error propagates unchanged.
        let mut io = FakeEnable {
            record_error: -libc::EACCES,
            ..FakeEnable::default()
        };
        assert_eq!(
            run_enable(&mut io, MODE_JOURNAL, false).status,
            -libc::EACCES
        );
        assert_eq!(io.mutations(), 0);
    }

    #[test]
    fn enable_e2_reads_the_journal_tag_owner_and_writes_no_record_off_primary() {
        let mut io = FakeEnable {
            journal: Ok(false),
            ..FakeEnable::default()
        };
        assert_eq!(
            run_enable(&mut io, MODE_JOURNAL, false).status,
            -libc::EINVAL
        );
        assert_eq!(io.events, ["record", "journal"]);
        assert_eq!(io.mutations(), 0);

        // A journal read failure propagates (OPEN-1: the create path's
        // non-JOURNALING image has no journal header).
        let mut io = FakeEnable {
            journal: Err(-libc::ENOENT),
            ..FakeEnable::default()
        };
        assert_eq!(
            run_enable(&mut io, MODE_JOURNAL, false).status,
            -libc::ENOENT
        );
        assert_eq!(io.mutations(), 0);
    }

    #[test]
    fn enable_e3_failure_writes_no_record() {
        let mut io = FakeEnable {
            snapshot: Err(-libc::EINVAL),
            ..FakeEnable::default()
        };
        assert_eq!(
            run_enable(&mut io, MODE_SNAPSHOT, true).status,
            -libc::EINVAL
        );
        assert_eq!(io.events, ["record", "snapshot"]);
        assert_eq!(io.record_writes.len(), 0);
        assert_eq!(io.notifies.len(), 0);
    }

    #[test]
    fn enable_e4_failure_keeps_the_snapshot_for_the_create_cleanup() {
        // E4 is the last mutation; a failed record write leaves the snapshot
        // behind, which the create path retires (D1) and a public enable
        // leaves in place (stock crash row "E3 snapshot added").
        let mut io = FakeEnable {
            record_write: -libc::ENOSPC,
            ..FakeEnable::default()
        };
        let outcome = run_enable(&mut io, MODE_SNAPSHOT, true);
        assert_eq!(
            outcome,
            MirrorEnable {
                status: -libc::ENOSPC,
                snapshot_id: Some(11),
            }
        );
        assert_eq!(io.events, ["record", "snapshot", "write"]);
        assert_eq!(io.record_writes.len(), 0);
        assert_eq!(io.notifies.len(), 0);
    }

    #[test]
    fn enable_crash_row_three_stray_snapshot_gets_a_new_global_id() {
        // A crash after E3 (no record) leaves one mirror snapshot. A later
        // enable writes a NEW global id and a new primary snapshot; the stray
        // snapshot stays until it is removed.
        let mut crashed = FakeEnable {
            record_write: -libc::EIO,
            ..FakeEnable::default()
        };
        let first = run_enable(&mut crashed, MODE_SNAPSHOT, true);
        assert_eq!(first.snapshot_id, Some(11));
        assert_eq!(crashed.record_writes.len(), 0);

        let mut resumed = FakeEnable::default();
        assert_eq!(run_enable(&mut resumed, MODE_SNAPSHOT, false).status, 0);
        assert_eq!(resumed.snapshot_calls.len(), 1);
        assert_ne!(resumed.record_writes[0].0, crashed.snapshot_calls[0].0);
    }

    #[test]
    fn enable_crash_row_four_is_a_complete_no_op() {
        // Record written, notification lost: the image is complete and a
        // retry is a no-op (rbd-mirror learns on its next pool scan).
        let mut io = FakeEnable::with_record(MODE_SNAPSHOT, STATE_ENABLED);
        assert_eq!(
            run_enable(&mut io, MODE_SNAPSHOT, true),
            MirrorEnable::default()
        );
        assert_eq!(io.mutations(), 0);
    }

    /// The P5 child read of one fake child.
    #[derive(Clone, Copy, Default)]
    enum ChildRead {
        /// No record: the disable proceeds.
        #[default]
        Absent,
        /// A record in some state: `-EBUSY`.
        Record,
        /// A record read error: `-EBUSY` as well (spec P5).
        ReadError,
    }

    /// A durable-state fake of P2-P9: the pool mode, the record, the child
    /// check, the metadata key, the shared internal disable (with the real P7e
    /// retirement rule over a fake snapshot list), the feature path and the
    /// NON_PRIMARY contribution, with one injectable failure per step.
    struct FakeDisable {
        pool_mode: u32,
        pool_error: c_int,
        record: Option<MirrorImageRecord>,
        record_error: c_int,
        write_error: c_int,
        child: ChildRead,
        has_writer: bool,
        read_only: bool,
        lift: c_int,
        key_present: bool,
        key_error: c_int,
        internal: c_int,
        promotion: Option<PromotionState>,
        snapshots: Vec<SnapEntry>,
        retire_failures: Vec<(Vec<u8>, c_int)>,
        retired: Vec<(Vec<u8>, c_int)>,
        feature: c_int,
        features: u64,
        events: Vec<&'static str>,
        writes: Vec<(Vec<u8>, i32, i32)>,
        notifies: Vec<u32>,
        promoted: u32,
        kept: bool,
    }

    impl Default for FakeDisable {
        fn default() -> Self {
            Self {
                pool_mode: POOL_MODE_IMAGE,
                pool_error: 0,
                record: None,
                record_error: 0,
                write_error: 0,
                child: ChildRead::Absent,
                has_writer: true,
                read_only: false,
                lift: 0,
                key_present: true,
                key_error: 0,
                internal: 0,
                promotion: None,
                snapshots: Vec::new(),
                retire_failures: Vec::new(),
                retired: Vec::new(),
                feature: 0,
                features: 0,
                events: Vec::new(),
                writes: Vec::new(),
                notifies: Vec::new(),
                promoted: 0,
                kept: false,
            }
        }
    }

    impl FakeDisable {
        fn with_record(mode: i32, state: i32) -> Self {
            Self {
                record: Some(MirrorImageRecord {
                    mode,
                    global_image_id: b"global".to_vec(),
                    state,
                }),
                ..Self::default()
            }
        }

        fn with_snapshot(mut self, id: u64, namespace: SnapshotNamespace, name: &[u8]) -> Self {
            // The observed list is newest-first (descending IDs).
            self.snapshots.push((id, namespace, name.to_vec()));
            self
        }

        fn retired_names(&self) -> Vec<Vec<u8>> {
            self.retired.iter().map(|(name, _)| name.clone()).collect()
        }

        fn mirror_snapshot_names(&self) -> Vec<Vec<u8>> {
            self.snapshots
                .iter()
                .filter(|(_, namespace, _)| matches!(namespace, SnapshotNamespace::Mirror { .. }))
                .map(|(_, _, name)| name.clone())
                .collect()
        }
    }

    impl MirrorDisableIo for FakeDisable {
        fn pool_mode(&mut self) -> Result<u32, c_int> {
            self.events.push("mode");
            if self.pool_error != 0 {
                return Err(self.pool_error);
            }
            Ok(self.pool_mode)
        }

        fn mirror_record(&mut self) -> Result<Option<MirrorImageRecord>, c_int> {
            self.events.push("record");
            if self.record_error != 0 {
                return Err(self.record_error);
            }
            Ok(self.record.clone())
        }

        fn resume_journal_cleanup(&mut self) -> c_int {
            self.events.push("resume");
            if self.features & FEATURE_JOURNALING == 0 {
                return 0;
            }
            self.events.push("feature");
            if self.feature != 0 {
                return self.feature;
            }
            self.features &= !FEATURE_JOURNALING;
            0
        }

        fn write_state(&mut self, state: i32) -> c_int {
            self.events.push("write");
            if self.write_error != 0 {
                return self.write_error;
            }
            let (global_id, mode) = {
                let Some(record) = self.record.as_mut() else {
                    return -libc::EINVAL;
                };
                record.state = state;
                (record.global_image_id.clone(), record.mode)
            };
            self.writes.push((global_id, mode, state));
            0
        }

        fn children(&mut self) -> Result<(), c_int> {
            self.events.push("children");
            match self.child {
                ChildRead::Absent => child_mirror_block(Err(ClassReadError::Remote(-libc::ENOENT))),
                ChildRead::Record => child_mirror_block(Ok(Vec::new())),
                ChildRead::ReadError => child_mirror_block(Err(ClassReadError::Remote(-libc::EIO))),
            }
        }

        fn lift_non_primary(&mut self) -> Result<(), c_int> {
            self.events.push("lift");
            if self.lift != 0 {
                return Err(self.lift);
            }
            self.read_only = false;
            Ok(())
        }

        fn remove_image_meta_key(&mut self) -> Result<(), c_int> {
            self.events.push("key");
            if self.key_error != 0 {
                return Err(self.key_error);
            }
            // The ordinary metadata path reports an absent key; P6 treats it as
            // success either way.
            if self.key_present {
                self.key_present = false;
            }
            Ok(())
        }

        fn internal_disable(&mut self, force: bool) -> c_int {
            self.events.push("internal");
            if self.internal != 0 {
                return self.internal;
            }
            let record = self.record.clone().expect("P4 wrote the record");
            // P7a/P7b: the role gate (PRIMARY/UNKNOWN pass, a non-primary or
            // orphan image without force is -EINVAL).
            let promotion = self.promotion.unwrap_or(PromotionState::Primary);
            let needs_promotion = match disable_needs_promotion(promotion, force) {
                Ok(needs_promotion) => needs_promotion,
                Err(status) => return status,
            };
            // P7c: only a record that is not DISABLING is written, and only
            // that write is notified.
            if record.state != STATE_DISABLING {
                self.writes
                    .push((record.global_image_id.clone(), record.mode, STATE_DISABLING));
                self.notifies.push(STATE_DISABLING as u32);
            }
            // P7d.
            if needs_promotion {
                self.events.push("promote");
                self.promoted += 1;
                self.promotion = Some(PromotionState::Primary);
            }
            // P7e: the real retirement rule over the fake's durable list.
            if record.mode == MODE_SNAPSHOT {
                let snapshots = std::mem::take(&mut self.snapshots);
                let failures = std::mem::take(&mut self.retire_failures);
                let mut retired = Vec::new();
                let status = retire_mirror_snapshots(&snapshots, |_, name| {
                    let outcome = failures
                        .iter()
                        .find(|(failed, _)| failed == name)
                        .map_or(0, |(_, status)| *status);
                    retired.push((name.to_vec(), outcome));
                    outcome
                });
                // A retired snapshot leaves the durable list; a failed one
                // stays for the rerun, and every other namespace is untouched.
                self.snapshots = snapshots
                    .into_iter()
                    .filter(|(_, namespace, name)| {
                        !matches!(namespace, SnapshotNamespace::Mirror { .. })
                            || retired.iter().any(|(failed, status)| {
                                failed == name && *status != 0 && *status != -libc::ENOENT
                            })
                    })
                    .collect();
                self.retired = retired;
                if status != 0 {
                    return status;
                }
            }
            // P7f.
            self.record = None;
            self.notifies.push(STATE_DISABLED);
            0
        }

        fn keep_non_primary_lifted(&mut self) {
            self.events.push("keep");
            self.kept = true;
        }

        fn restore_non_primary(&mut self) {
            self.events.push("restore");
            self.read_only = true;
        }

        fn feature_disable(&mut self) -> c_int {
            self.events.push("feature");
            let requested = self.feature;
            let status = feature_disable_status(self.has_writer, || requested);
            if status == 0 && self.has_writer {
                self.features &= !FEATURE_JOURNALING;
            }
            status
        }
    }

    #[test]
    fn disable_p2_requires_image_pool_mode() {
        for mode in [
            mirror_pool::MODE_DISABLED,
            mirror_pool::MODE_POOL,
            mirror_pool::MODE_INIT_ONLY,
        ] {
            let mut io = FakeDisable {
                pool_mode: mode,
                ..FakeDisable::with_record(MODE_JOURNAL, STATE_ENABLED)
            };
            assert_eq!(run_disable(&mut io, false), -libc::EINVAL);
            assert_eq!(io.events, ["mode"]);
        }
        let mut io = FakeDisable {
            pool_error: -libc::EACCES,
            ..FakeDisable::with_record(MODE_JOURNAL, STATE_ENABLED)
        };
        assert_eq!(run_disable(&mut io, false), -libc::EACCES);
        assert_eq!(io.events, ["mode"]);
    }

    #[test]
    fn disable_p3_absent_record_is_success_and_resumes_leftover_journaling() {
        // No record and no JOURNALING: an idempotent no-op.
        let mut io = FakeDisable::default();
        assert_eq!(run_disable(&mut io, false), 0);
        assert_eq!(io.events, ["mode", "record", "resume"]);
        // No record with JOURNALING left (crash row "P9 partial"): the feature
        // path finishes the cleanup.
        let mut io = FakeDisable {
            features: FEATURE_JOURNALING,
            ..FakeDisable::default()
        };
        assert_eq!(run_disable(&mut io, false), 0);
        assert_eq!(io.events, ["mode", "record", "resume", "feature"]);
        assert_eq!(io.features & FEATURE_JOURNALING, 0);
        // A record read error is returned and nothing changes.
        let mut io = FakeDisable {
            record_error: -libc::EIO,
            ..FakeDisable::default()
        };
        assert_eq!(run_disable(&mut io, false), -libc::EIO);
        assert_eq!(io.writes.len(), 0);
    }

    #[test]
    fn disable_p4_writes_disabling_without_a_notification() {
        // The P4 state write sends no pool notification; the only notification
        // of a journal disable is P7f's DISABLED.
        let mut io = FakeDisable {
            features: FEATURE_JOURNALING,
            ..FakeDisable::with_record(MODE_JOURNAL, STATE_ENABLED)
        };
        assert_eq!(run_disable(&mut io, false), 0);
        assert_eq!(
            io.events,
            [
                "mode", "record", "write", "children", "internal", "keep", "feature"
            ]
        );
        assert_eq!(
            io.writes,
            vec![(b"global".to_vec(), MODE_JOURNAL, STATE_DISABLING)]
        );
        assert_eq!(io.notifies, vec![STATE_DISABLED]);
        // A failing P4 write changes nothing.
        let mut io = FakeDisable {
            write_error: -libc::ENOSPC,
            ..FakeDisable::with_record(MODE_JOURNAL, STATE_ENABLED)
        };
        assert_eq!(run_disable(&mut io, false), -libc::ENOSPC);
        assert_eq!(io.events, ["mode", "record", "write"]);
    }

    #[test]
    fn disable_p5_any_child_record_or_read_error_is_ebusy_after_rollback() {
        for child in [ChildRead::Record, ChildRead::ReadError] {
            let mut io = FakeDisable {
                child,
                ..FakeDisable::with_record(MODE_JOURNAL, STATE_ENABLED)
            };
            assert_eq!(run_disable(&mut io, false), -libc::EBUSY);
            // P8: restore the contribution, then the ENABLED record, no notify.
            assert_eq!(
                io.events,
                ["mode", "record", "write", "children", "restore", "write"]
            );
            assert_eq!(
                io.record.as_ref().map(|record| record.state),
                Some(STATE_ENABLED)
            );
            assert_eq!(io.writes.len(), 2);
            assert_eq!(io.writes[1].2, STATE_ENABLED);
            assert!(io.notifies.is_empty());
        }
    }

    #[test]
    fn disable_child_check_blocks_every_result_but_a_missing_record() {
        assert_eq!(
            child_mirror_block(Err(ClassReadError::Remote(-libc::ENOENT))),
            Ok(())
        );
        for read in [
            Ok(Vec::new()),
            Err(ClassReadError::Remote(-libc::EIO)),
            Err(ClassReadError::Remote(-libc::EACCES)),
            Err(ClassReadError::InvalidRequest),
            Err(ClassReadError::InvalidReply),
            Err(ClassReadError::Allocation),
        ] {
            assert_eq!(child_mirror_block(read), Err(-libc::EBUSY));
        }
    }

    #[test]
    fn disable_p6_absent_key_is_success_and_a_key_error_rolls_back() {
        // Crash row "P6 key removed": the absent key is success.
        let mut io = FakeDisable {
            key_present: false,
            ..FakeDisable::with_record(MODE_SNAPSHOT, STATE_ENABLED)
        };
        assert_eq!(run_disable(&mut io, false), 0);
        assert!(io.record.is_none());
        // A key-removal error (e.g. the -EROFS of a read-only handle) rolls the
        // record back and skips P7.
        let mut io = FakeDisable {
            key_error: -libc::EROFS,
            ..FakeDisable::with_record(MODE_SNAPSHOT, STATE_ENABLED)
        };
        assert_eq!(run_disable(&mut io, false), -libc::EROFS);
        assert!(!io.events.contains(&"internal"));
        assert_eq!(
            io.record.as_ref().map(|record| record.state),
            Some(STATE_ENABLED)
        );
    }

    #[test]
    fn disable_snapshot_p_step_order_lifts_before_the_metadata_key() {
        let mut io = FakeDisable {
            read_only: true,
            ..FakeDisable::with_record(MODE_SNAPSHOT, STATE_ENABLED)
        }
        .with_snapshot(11, mirror_ns(SNAP_STATE_PRIMARY, true), b"a");
        assert_eq!(run_disable(&mut io, false), 0);
        assert_eq!(
            io.events,
            [
                "mode", "record", "write", "children", "lift", "key", "internal", "keep"
            ]
        );
        // The lift makes the handle writable for P6's metadata remove, and a
        // successful disable keeps it lifted (stock).
        assert!(!io.read_only);
        assert!(io.kept);
        assert!(io.record.is_none());
        assert!(io.snapshots.is_empty());
    }

    #[test]
    fn disable_p7e_retires_every_mirror_snapshot_and_returns_the_first_error() {
        let mut io = FakeDisable {
            retire_failures: vec![(b"b".to_vec(), -libc::EIO)],
            ..FakeDisable::with_record(MODE_SNAPSHOT, STATE_ENABLED)
        }
        .with_snapshot(13, mirror_ns(SNAP_STATE_PRIMARY, true), b"c")
        .with_snapshot(12, mirror_ns(SNAP_STATE_PRIMARY, true), b"b")
        .with_snapshot(11, mirror_ns(SNAP_STATE_PRIMARY, true), b"a")
        .with_snapshot(10, SnapshotNamespace::User, b"user");
        assert_eq!(run_disable(&mut io, false), -libc::EIO);
        // Every mirror snapshot was attempted oldest first; the user snapshot
        // is not touched.
        assert_eq!(
            io.retired_names(),
            vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()]
        );
        // P8: the record goes back to ENABLED, the failed snapshot stays.
        assert_eq!(
            io.record.as_ref().map(|record| record.state),
            Some(STATE_ENABLED)
        );
        assert_eq!(io.mirror_snapshot_names(), vec![b"b".to_vec()]);
        // Rerun: the middle failure is gone and the disable finishes.
        assert_eq!(run_disable(&mut io, false), 0);
        assert!(io.record.is_none());
        assert!(io.mirror_snapshot_names().is_empty());
        // Only the user snapshot is left.
        assert_eq!(io.snapshots.len(), 1);
        assert_eq!(io.snapshots[0].2, b"user".to_vec());
        assert_eq!(io.retired_names(), vec![b"b".to_vec()]);
    }

    #[test]
    fn disable_p7e_returns_the_first_failure_not_the_last() {
        // Two failures: the older one wins, whatever ran last.
        let mut io = FakeDisable {
            retire_failures: vec![
                (b"a".to_vec(), -libc::ENOSPC),
                (b"b".to_vec(), -libc::EPERM),
            ],
            ..FakeDisable::with_record(MODE_SNAPSHOT, STATE_ENABLED)
        }
        .with_snapshot(12, mirror_ns(SNAP_STATE_PRIMARY, true), b"b")
        .with_snapshot(11, mirror_ns(SNAP_STATE_PRIMARY, true), b"a");
        assert_eq!(run_disable(&mut io, false), -libc::ENOSPC);
        assert_eq!(io.retired_names(), vec![b"a".to_vec(), b"b".to_vec()]);
    }

    #[test]
    fn retire_mirror_snapshots_skips_other_namespaces_and_absent_entries() {
        let snapshots = vec![
            (12, mirror_ns(SNAP_STATE_PRIMARY, true), b"new".to_vec()),
            (11, SnapshotNamespace::User, b"user".to_vec()),
            (
                10,
                mirror_ns(SNAP_STATE_NON_PRIMARY, false),
                b"old".to_vec(),
            ),
        ];
        let mut calls = Vec::new();
        assert_eq!(
            retire_mirror_snapshots(&snapshots, |_, name| {
                calls.push(name.to_vec());
                -libc::ENOENT
            }),
            0
        );
        assert_eq!(calls, vec![b"old".to_vec(), b"new".to_vec()]);
    }

    #[test]
    fn disable_demoted_image_without_force_is_einval_and_with_force_promotes() {
        // P7b: an orphan/non-primary image without force rolls back to ENABLED.
        for promotion in [PromotionState::NonPrimary, PromotionState::Orphan] {
            let mut io = FakeDisable {
                promotion: Some(promotion),
                ..FakeDisable::with_record(MODE_SNAPSHOT, STATE_ENABLED)
            }
            .with_snapshot(11, mirror_ns(SNAP_STATE_PRIMARY_DEMOTED, true), b"a");
            assert_eq!(run_disable(&mut io, false), -libc::EINVAL);
            assert_eq!(io.promoted, 0);
            assert_eq!(
                io.record.as_ref().map(|record| record.state),
                Some(STATE_ENABLED)
            );
            assert_eq!(io.snapshots.len(), 1);
            // With force: P7d promotes, then P7e/P7f remove everything.
            let mut io = FakeDisable {
                promotion: Some(promotion),
                ..FakeDisable::with_record(MODE_SNAPSHOT, STATE_ENABLED)
            }
            .with_snapshot(11, mirror_ns(SNAP_STATE_PRIMARY_DEMOTED, true), b"a");
            assert_eq!(run_disable(&mut io, true), 0);
            assert_eq!(io.promoted, 1);
            assert!(io.record.is_none());
            assert!(io.snapshots.is_empty());
        }
    }

    #[test]
    fn disable_p9_failure_keeps_journaling_and_the_second_call_finishes() {
        let mut io = FakeDisable {
            features: FEATURE_JOURNALING,
            feature: -libc::EIO,
            ..FakeDisable::with_record(MODE_JOURNAL, STATE_ENABLED)
        };
        assert_eq!(run_disable(&mut io, false), -libc::EIO);
        // The record is gone (P7f) and JOURNALING stays as repair state.
        assert!(io.record.is_none());
        assert_ne!(io.features & FEATURE_JOURNALING, 0);
        // The retry finds no record and finishes the feature cleanup.
        io.feature = 0;
        assert_eq!(run_disable(&mut io, false), 0);
        assert_eq!(io.features & FEATURE_JOURNALING, 0);
    }

    #[test]
    fn disable_read_only_handle_follows_stock_per_mode() {
        // Journal mode: P4-P7 are object-class writes; P9 cannot run without a
        // writer and stock ignores its -EROFS, so the call succeeds and keeps
        // JOURNALING and the journal (D5).
        let mut io = FakeDisable {
            has_writer: false,
            features: FEATURE_JOURNALING,
            feature: -libc::EROFS,
            ..FakeDisable::with_record(MODE_JOURNAL, STATE_ENABLED)
        };
        assert_eq!(run_disable(&mut io, false), 0);
        assert!(io.record.is_none());
        assert_ne!(io.features & FEATURE_JOURNALING, 0);
        // Snapshot mode: P6's metadata remove answers -EROFS, P8 rolls the
        // record back and the call returns -EROFS.
        let mut io = FakeDisable {
            has_writer: false,
            key_error: -libc::EROFS,
            ..FakeDisable::with_record(MODE_SNAPSHOT, STATE_ENABLED)
        };
        assert_eq!(run_disable(&mut io, false), -libc::EROFS);
        assert_eq!(
            io.record.as_ref().map(|record| record.state),
            Some(STATE_ENABLED)
        );
        // The P9 rule itself: a handle without a writer never runs the request.
        assert_eq!(feature_disable_status(false, || -libc::EROFS), 0);
        assert_eq!(feature_disable_status(true, || -libc::EROFS), -libc::EROFS);
        assert_eq!(feature_disable_status(true, || 0), 0);
    }

    #[test]
    fn disable_crash_rows_resume_from_every_durable_state() {
        // P4: record DISABLING, snapshots and key present. The state write is
        // a no-op (no second DISABLING notification) and the disable finishes.
        let mut io = FakeDisable {
            ..FakeDisable::with_record(MODE_SNAPSHOT, STATE_DISABLING)
        }
        .with_snapshot(11, mirror_ns(SNAP_STATE_PRIMARY, true), b"a");
        assert_eq!(run_disable(&mut io, false), 0);
        assert_eq!(io.writes.len(), 1);
        assert_eq!(io.writes[0].2, STATE_DISABLING);
        assert_eq!(io.notifies, vec![STATE_DISABLED]);
        assert!(io.record.is_none());
        // P6 key removed: the absent key is success.
        let mut io = FakeDisable {
            key_present: false,
            ..FakeDisable::with_record(MODE_SNAPSHOT, STATE_DISABLING)
        }
        .with_snapshot(11, mirror_ns(SNAP_STATE_PRIMARY, true), b"a");
        assert_eq!(run_disable(&mut io, false), 0);
        assert!(io.record.is_none());
        // P7d forced promote done: the image is primary again with DISABLING.
        let mut io = FakeDisable {
            key_present: false,
            promotion: Some(PromotionState::Primary),
            ..FakeDisable::with_record(MODE_SNAPSHOT, STATE_DISABLING)
        }
        .with_snapshot(12, mirror_ns(SNAP_STATE_PRIMARY, true), b"new")
        .with_snapshot(11, mirror_ns(SNAP_STATE_PRIMARY, true), b"old");
        assert_eq!(run_disable(&mut io, false), 0);
        assert_eq!(io.promoted, 0);
        assert!(io.record.is_none());
        // P7e partial: two mirror snapshots gone, one left; the resume removes
        // the remaining one and the record.
        let mut io = FakeDisable {
            key_present: false,
            ..FakeDisable::with_record(MODE_SNAPSHOT, STATE_DISABLING)
        }
        .with_snapshot(11, mirror_ns(SNAP_STATE_PRIMARY, true), b"left");
        assert_eq!(run_disable(&mut io, false), 0);
        assert_eq!(io.retired_names(), vec![b"left".to_vec()]);
        assert!(io.record.is_none());
        // P7f record removed: P3 is a completed no-op.
        let mut io = FakeDisable::default();
        assert_eq!(run_disable(&mut io, false), 0);
        assert_eq!(io.events, ["mode", "record", "resume"]);
        // P8 rollback written: an ENABLED image with fewer snapshots disables
        // like an ordinary enabled one.
        let mut io = FakeDisable {
            ..FakeDisable::with_record(MODE_SNAPSHOT, STATE_ENABLED)
        }
        .with_snapshot(11, mirror_ns(SNAP_STATE_PRIMARY, true), b"a");
        assert_eq!(run_disable(&mut io, false), 0);
        assert!(io.record.is_none());
        // P9 partial: record gone, JOURNALING set, journal partly removed.
        let mut io = FakeDisable {
            features: FEATURE_JOURNALING,
            ..FakeDisable::default()
        };
        assert_eq!(run_disable(&mut io, false), 0);
        assert_eq!(io.events, ["mode", "record", "resume", "feature"]);
        assert_eq!(io.features & FEATURE_JOURNALING, 0);
    }

    use std::ptr;
}
