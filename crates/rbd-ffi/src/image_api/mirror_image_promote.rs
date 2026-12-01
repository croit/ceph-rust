// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned C mirror-image promote/demote entry points.
//!
//! `rbd_mirror_image_promote(image, force)` takes the primary role of a
//! mirrored image, and `rbd_mirror_image_demote(image)` gives it up. Both
//! are under `experimental-write` and require a writable image handle. The
//! promotion state is derived (journal tag owner for journal mode, newest
//! mirror-namespace snapshot for snapshot mode); the `MirrorImage` record
//! is never touched.

use super::mirror_image::{MODE_JOURNAL, MODE_SNAPSHOT};
use super::{
    ImageHandle, context_errno, head_errno,
    mirror_image::{journal_codec_errno, journal_decode_errno},
    mirror_image_enable::{
        MirrorSnapshotKind, NO_SNAP, PrimarySnapshotGate, SNAP_STATE_NON_PRIMARY,
        SNAP_STATE_PRIMARY, SNAP_STATE_PRIMARY_DEMOTED, acquire_snapshot_owner,
        can_create_primary_snapshot, create_mirror_snapshot, get_mirror_record, observe_snapshots,
        set_features,
    },
    mirror_image_info::{PromotionState, journal_promotion, snapshot_promotion},
    read_errno,
};
use crate::journal_io::{RadosJournalBackend, header_object_name, newest_tag_of_class};
use crate::rados_context::RadosContextPair;
use rustyrados::diag;
use rustyrbd::{
    JournalBackend, JournalGeometry, JournalObjectPosition, JournalTagPredecessor, SnapshotInfo,
    decode_journal_image_client, decode_journal_tag, decode_tag_data, encode_image_client_data,
    encode_tag_data, journal_client_update_data_input,
};
use std::os::raw::{c_int, c_void};
use std::sync::Arc;

const STATE_ENABLED: i32 = 1;

const FEATURE_EXCLUSIVE_LOCK: u64 = 1 << 2;
const FEATURE_NON_PRIMARY: u64 = 1 << 10;

/// Pinned journal owner UUIDs: the local mirror daemon is the empty string.
const LOCAL_MIRROR_UUID: &[u8] = b"";
const ORPHAN_MIRROR_UUID: &[u8] = b"<orphan>";

/// Pinned journal entry preamble and demote/promote event type.
#[cfg(test)]
const JOURNAL_ENTRY_PREAMBLE: u64 = 0x3141592653589793;

/// The opened image journal: geometry, the image client's tag class and
/// commit position.
struct JournalView {
    geometry: JournalGeometry,
    tag_class: u64,
    commit_positions: Vec<JournalObjectPosition>,
}

/// Open the image journal through the RADOS backend: geometry plus the
/// image client's tag class and commit position, validated against the
/// geometry.
fn open_journal(backend: &RadosJournalBackend) -> Result<JournalView, c_int> {
    let geometry = backend.get_geometry()?;
    let raw = backend.get_client(b"")?;
    let client = decode_journal_image_client(&raw).map_err(journal_codec_errno)?;
    geometry
        .validate_positions(&client.commit_positions)
        .map_err(journal_codec_errno)?;
    Ok(JournalView {
        geometry,
        tag_class: client.tag_class,
        commit_positions: client.commit_positions,
    })
}

/// Set the durable image-client resync flag without replacing its commit position.
pub(super) fn request_journal_resync(
    contexts: &RadosContextPair,
    image_id: &[u8],
) -> Result<(), c_int> {
    let object = header_object_name(image_id)?;
    let watch = contexts
        .watch_metadata_object(&object)
        .map_err(context_errno)?;
    let backend = RadosJournalBackend::open(contexts, image_id)?;
    let view = open_journal(&backend)?;
    let status = watch.check();
    if status < 0 {
        return Err(status);
    }
    let data = encode_image_client_data(view.tag_class, true);
    let input = journal_client_update_data_input(b"", &data).map_err(journal_codec_errno)?;
    let status = backend.class_write(c"client_update_data", &input);
    if status < 0 {
        return Err(status);
    }
    // A notification failure cannot undo the persisted resync request.
    let status = contexts.notify_metadata_object(&object, &[], 5000);
    if status < 0 {
        diag!("WARNING journal resync request persisted but notification failed ({status})");
    }
    Ok(())
}

/// Allocate a journal tag from `get_next_tag_tid` (a `-ESTALE` retry from
/// the next tid, matching the reference) and read it back to verify the
/// owner. Returns the tag tid.
fn allocate_journal_tag(
    backend: &RadosJournalBackend,
    tag_class: u64,
    tag_data: &[u8],
) -> Result<u64, c_int> {
    loop {
        let tid = backend.get_next_tag_tid()?;
        match backend.tag_create(tid, tag_class, tag_data) {
            Ok(()) => {}
            Err(status) if status == -libc::ESTALE => continue,
            Err(status) => return Err(status),
        }
        let reply = backend.get_tag(tid)?;
        let tag = decode_journal_tag(&reply).map_err(journal_decode_errno)?;
        if tag.tid != tid || tag.tag_class != tag_class {
            return Err(-libc::EIO);
        }
        decode_tag_data(tag.data).map_err(journal_decode_errno)?;
        return Ok(tid);
    }
}

/// Encode the demote/promote event entry object payload: the entry
/// preamble, version, tids, the v5 event frame (type 13) followed by the
/// separate zero-timestamp metadata frame, and the CRC32C over all preceding bytes.
fn enc_demote_promote_entry(entry_tid: u64, tag_tid: u64) -> Vec<u8> {
    let mut event = Vec::with_capacity(32);
    rustyrbd::encode_journal_event_entry(
        &rustyrbd::JournalEvent::MirrorPromoteDemote,
        0,
        0,
        &mut event,
    )
    .expect("fixed-size event frame encodes");
    let mut payload = Vec::with_capacity(33 + event.len());
    rustyrbd::encode_journal_record(entry_tid, tag_tid, &event, &mut payload)
        .expect("fixed-size journal record encodes");
    payload
}

/// Prune a commit position to one entry per splay offset (newest wins):
/// the new position plus the previous positions with unseen offsets.
fn prune_commit_positions(
    existing: &[JournalObjectPosition],
    new: JournalObjectPosition,
    splay_width: u8,
) -> Vec<JournalObjectPosition> {
    let width = splay_width as usize;
    let mut seen = vec![false; width];
    let mut out = Vec::with_capacity(width);
    seen[(new.object_number % splay_width as u64) as usize] = true;
    out.push(new);
    for position in existing {
        let offset = (position.object_number % splay_width as u64) as usize;
        if seen[offset] {
            continue;
        }
        seen[offset] = true;
        out.push(*position);
    }
    out
}

fn promotion_predecessor(owner: &[u8], tag_tid: u64, force: bool) -> JournalTagPredecessor {
    if !force && owner == ORPHAN_MIRROR_UUID {
        JournalTagPredecessor {
            mirror_uuid: ORPHAN_MIRROR_UUID.to_vec(),
            commit_valid: true,
            tag_tid,
            entry_tid: 1,
        }
    } else {
        JournalTagPredecessor {
            mirror_uuid: LOCAL_MIRROR_UUID.to_vec(),
            commit_valid: true,
            tag_tid,
            entry_tid: 0,
        }
    }
}

/// The pinned journal promote: a new local-owner tag (predecessor from the
/// current owner), the demote/promote event at entry 0, and the pruned
/// client commit position.
fn journal_promote(contexts: &RadosContextPair, image_id: &[u8], force: bool) -> c_int {
    let backend = match RadosJournalBackend::open(contexts, image_id) {
        Ok(backend) => backend,
        Err(status) => return status,
    };
    let view = match open_journal(&backend) {
        Ok(view) => view,
        Err(status) => return status,
    };
    let (newest_tag_tid, tag_data) = match newest_tag_of_class(&backend, view.tag_class) {
        Ok(tag) => tag,
        Err(status) => return status,
    };
    let owner = match decode_tag_data(&tag_data) {
        Ok(data) => data.owner,
        Err(_) => return -libc::EBADMSG,
    };
    let predecessor = promotion_predecessor(&owner, newest_tag_tid, force);
    let tag_data = match encode_tag_data(LOCAL_MIRROR_UUID, &predecessor) {
        Ok(data) => data,
        Err(error) => return journal_codec_errno(error),
    };
    let tag_tid = match allocate_journal_tag(&backend, view.tag_class, &tag_data) {
        Ok(tag_tid) => tag_tid,
        Err(status) => return status,
    };
    let object_number = match backend.append_active(&enc_demote_promote_entry(0, tag_tid)) {
        Ok(number) => number,
        Err(status) => return status,
    };
    let positions = prune_commit_positions(
        &view.commit_positions,
        JournalObjectPosition {
            object_number,
            tag_tid,
            entry_tid: 0,
        },
        view.geometry.splay_width,
    );
    match backend.client_commit(b"", &positions) {
        Ok(()) => 0,
        Err(status) => status,
    }
}

/// The pinned journal demote: the tag owner must be local, and the new orphan
/// tag links the last committed position. The caller holds the exclusive-lock
/// owner and checked the `EXCLUSIVE_LOCK` feature.
fn journal_demote(contexts: &RadosContextPair, image_id: &[u8]) -> c_int {
    let backend = match RadosJournalBackend::open(contexts, image_id) {
        Ok(backend) => backend,
        Err(status) => return status,
    };
    let view = match open_journal(&backend) {
        Ok(view) => view,
        Err(status) => return status,
    };
    let (_, tag_data) = match newest_tag_of_class(&backend, view.tag_class) {
        Ok(tag) => tag,
        Err(status) => return status,
    };
    let owner = match decode_tag_data(&tag_data) {
        Ok(data) => data.owner,
        Err(_) => return -libc::EBADMSG,
    };
    if owner != LOCAL_MIRROR_UUID {
        return -libc::EINVAL;
    }
    let predecessor = match view.commit_positions.first() {
        Some(position) => JournalTagPredecessor {
            mirror_uuid: LOCAL_MIRROR_UUID.to_vec(),
            commit_valid: true,
            tag_tid: position.tag_tid,
            entry_tid: position.entry_tid,
        },
        None => JournalTagPredecessor {
            mirror_uuid: LOCAL_MIRROR_UUID.to_vec(),
            commit_valid: false,
            tag_tid: 0,
            entry_tid: 0,
        },
    };
    let tag_data = match encode_tag_data(ORPHAN_MIRROR_UUID, &predecessor) {
        Ok(data) => data,
        Err(error) => return journal_codec_errno(error),
    };
    let tag_tid = match allocate_journal_tag(&backend, view.tag_class, &tag_data) {
        Ok(tag_tid) => tag_tid,
        Err(status) => return status,
    };
    let object_number = match backend.append_active(&enc_demote_promote_entry(0, tag_tid)) {
        Ok(number) => number,
        Err(status) => return status,
    };
    let positions = prune_commit_positions(
        &view.commit_positions,
        JournalObjectPosition {
            object_number,
            tag_tid,
            entry_tid: 0,
        },
        view.geometry.splay_width,
    );
    match backend.client_commit(b"", &positions) {
        Ok(()) => 0,
        Err(status) => status,
    }
}

/// Read the current head feature mask.
fn head_features(contexts: &RadosContextPair, image_id: &[u8]) -> Result<u64, c_int> {
    let mut pair = contexts.duplicate_metadata_pair().map_err(context_errno)?;
    let observed = pair
        .observe_read_only_head_by_id_allocated(image_id.to_vec())
        .map_err(head_errno)?;
    Ok(observed.head.header().features)
}

/// Resolve one snapshot by id for the rollback.
fn find_snapshot_info(
    contexts: &RadosContextPair,
    image_id: &[u8],
    snapshot_id: u64,
) -> Result<SnapshotInfo, c_int> {
    let mut pair = contexts.duplicate_metadata_pair().map_err(context_errno)?;
    let observed = pair
        .observe_read_only_head_by_id_allocated(image_id.to_vec())
        .map_err(head_errno)?;
    for &id in &observed.head.snap_context().ids {
        if id != snapshot_id {
            continue;
        }
        let info = pair
            .observe_snapshot_info_allocated(image_id, id)
            .map_err(read_errno)?;
        if info.user_version != observed.head.user_version() {
            return Err(-libc::EAGAIN);
        }
        return Ok(info.value);
    }
    Err(-libc::ENOENT)
}

/// The pinned snapshot promote: the primary-snapshot gate, an orphan
/// snapshot when forced, a rollback to the last complete state, the
/// primary mirror snapshot, and clearing the non-primary feature bit.
/// `demoted` marks the flip-back of a locally demoted image, which the
/// primary-snapshot gate accepts without force.
pub(super) fn snapshot_promote(
    handle: &ImageHandle,
    contexts: &RadosContextPair,
    image_id: &[u8],
    global_id: &[u8],
    demoted: bool,
    force: bool,
) -> c_int {
    let (_, snaps) = match observe_snapshots(contexts, image_id) {
        Ok(snaps) => snaps,
        Err(status) => return status,
    };
    let PrimarySnapshotGate::Allowed {
        requires_orphan,
        rollback_snap_id,
    } = can_create_primary_snapshot(&snaps, demoted, force)
    else {
        return -libc::EINVAL;
    };
    if (requires_orphan || rollback_snap_id != NO_SNAP)
        && let Err(status) = create_mirror_snapshot(
            handle,
            image_id,
            global_id,
            b".mirror.non_primary.",
            MirrorSnapshotKind {
                state: SNAP_STATE_NON_PRIMARY,
                complete: true,
                clean_since: NO_SNAP,
                ignore_empty_peers: true,
            },
        )
        .and_then(|commit| commit.finish(handle))
    {
        return status;
    }
    // The orphan snapshot above may be forwarded to the current owner; from
    // here on this handle owns the transition and holds peer requests with
    // status 0 (empty ACK, requester retries) until promotion completes.
    let _block = match block_transition_requests(handle, super::AdminOp::MirrorImagePromote) {
        Ok(block) => block,
        Err(status) => return status,
    };
    if rollback_snap_id != NO_SNAP {
        let info = match find_snapshot_info(contexts, image_id, rollback_snap_id) {
            Ok(info) => info,
            Err(status) => return status,
        };
        let writer = match handle.admin_writer(super::AdminOp::SnapRollback) {
            Ok(writer) => writer,
            Err(status) => return status,
        };
        let committed = {
            let mut writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
            match writer.commit_rollback_to(&info, |_, _| 0) {
                Ok(committed) => committed,
                Err(status) => return status,
            }
        };
        let status = committed.finish(|| handle.notify_committed_update());
        if status != 0 {
            return status;
        }
    }
    let status = create_mirror_snapshot(
        handle,
        image_id,
        global_id,
        b".mirror.primary.",
        MirrorSnapshotKind {
            state: SNAP_STATE_PRIMARY,
            complete: false,
            clean_since: NO_SNAP,
            ignore_empty_peers: true,
        },
    )
    .and_then(|commit| commit.finish(handle));
    if let Err(status) = status {
        return status;
    }
    let features = match head_features(contexts, image_id) {
        Ok(features) => features,
        Err(status) => return status,
    };
    set_features(
        contexts,
        image_id,
        features & !FEATURE_NON_PRIMARY,
        FEATURE_NON_PRIMARY,
    )
}

/// Internal DisableRequest promotion bypasses the public ENABLED-state gate.
/// Snapshot promotion needs a writable owner that ignores NON_PRIMARY and
/// disables journal replay, just like internal snapshot cleanup.
pub(crate) fn promote_for_disable(
    contexts: &RadosContextPair,
    image_id: &[u8],
    global_id: &[u8],
    mode: i32,
) -> c_int {
    if mode == MODE_JOURNAL {
        return journal_promote(contexts, image_id, true);
    }
    if mode != MODE_SNAPSHOT {
        return -libc::EOPNOTSUPP;
    }
    let writer_contexts = match contexts.duplicate_metadata_pair() {
        Ok(pair) => pair,
        Err(error) => return super::context_errno(error),
    };
    let reader_contexts = match contexts.duplicate_metadata_pair() {
        Ok(pair) => pair,
        Err(error) => return super::context_errno(error),
    };
    let writer =
        match crate::FlatImageWriter::open_parent_snapshot_cleanup(writer_contexts, image_id) {
            Ok(writer) => writer,
            Err(refusal) => return refusal.errno(),
        };
    let mut handle = match super::open_read_only_with_pair(reader_contexts, image_id, true, None) {
        Ok(handle) => handle,
        Err(status) => return status,
    };
    handle.attach_writer(writer);
    if let Err(status) = handle.initialize_updates(super::ImageOpenKind::Normal) {
        return status;
    }
    snapshot_promote(&handle, &handle._contexts, image_id, global_id, false, true)
}

/// The pinned snapshot demote: set the non-primary feature bit and create
/// the demoted primary mirror snapshot.
fn snapshot_demote(
    handle: &ImageHandle,
    contexts: &RadosContextPair,
    image_id: &[u8],
    global_id: &[u8],
) -> c_int {
    let features = match head_features(contexts, image_id) {
        Ok(features) => features,
        Err(status) => return status,
    };
    let status = set_features(
        contexts,
        image_id,
        features | FEATURE_NON_PRIMARY,
        FEATURE_NON_PRIMARY,
    );
    if status != 0 {
        return status;
    }
    match create_mirror_snapshot(
        handle,
        image_id,
        global_id,
        b".mirror.primary.",
        MirrorSnapshotKind {
            state: SNAP_STATE_PRIMARY_DEMOTED,
            complete: false,
            clean_since: NO_SNAP,
            ignore_empty_peers: true,
        },
    )
    .and_then(|commit| commit.finish(handle))
    {
        Ok(_) => 0,
        Err(status) => status,
    }
}

/// The pinned promote gate: the record must be enabled, primary is
/// `-EINVAL`, non-primary without `force` is `-EBUSY`. The returned
/// promotion state tells a snapshot-mode promotion whether it flips a
/// locally demoted image back (`ORPHAN`).
fn promote_gate(
    contexts: &RadosContextPair,
    image_id: &[u8],
    force: bool,
) -> Result<(super::mirror_image::MirrorImageRecord, PromotionState), c_int> {
    let record = match get_mirror_record(contexts, image_id) {
        Ok(Some(record)) => record,
        Ok(None) => return Err(-libc::EINVAL),
        Err(status) => return Err(status),
    };
    if record.state != STATE_ENABLED {
        return Err(-libc::EINVAL);
    }
    let promotion = match record.mode {
        MODE_JOURNAL => journal_promotion(contexts, image_id),
        MODE_SNAPSHOT => snapshot_promotion(contexts, image_id, record.state),
        _ => return Err(-libc::EOPNOTSUPP),
    };
    let promotion = promotion?;
    if promotion == PromotionState::Primary {
        return Err(-libc::EINVAL);
    }
    if promotion == PromotionState::NonPrimary && !force {
        return Err(-libc::EBUSY);
    }
    Ok((record, promotion))
}

/// The pinned demote gate: the record must be enabled and primary.
fn demote_gate(
    contexts: &RadosContextPair,
    image_id: &[u8],
) -> Result<super::mirror_image::MirrorImageRecord, c_int> {
    let record = match get_mirror_record(contexts, image_id) {
        Ok(Some(record)) => record,
        Ok(None) => return Err(-libc::EINVAL),
        Err(status) => return Err(status),
    };
    if record.state != STATE_ENABLED {
        return Err(-libc::EINVAL);
    }
    let promotion = match record.mode {
        MODE_JOURNAL => journal_promotion(contexts, image_id),
        MODE_SNAPSHOT => snapshot_promotion(contexts, image_id, record.state),
        _ => return Err(-libc::EOPNOTSUPP),
    };
    let promotion = promotion?;
    if promotion != PromotionState::Primary {
        return Err(-libc::EINVAL);
    }
    Ok(record)
}

/// Hold forwarded peer requests during a mirror role transition. A blocked
/// peer receives an empty acknowledgement and retries; it never sees an
/// error (spec ffi-mirror-image-promote, "Peer request blocking").
fn block_transition_requests(
    handle: &ImageHandle,
    admission: super::AdminOp,
) -> Result<Option<crate::rados_context::RequestBlock>, c_int> {
    let writer = handle.admin_writer(admission)?;
    let writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
    writer.block_peer_requests(0)
}

fn promote_impl(handle: &ImageHandle, force: bool) -> c_int {
    let image_id = handle.observed.image_id.clone();
    let contexts = &handle._contexts;
    let (record, promotion) = match promote_gate(contexts, &image_id, force) {
        Ok(gate) => gate,
        Err(status) => return status,
    };
    match record.mode {
        MODE_JOURNAL => journal_promote(contexts, &image_id, force),
        MODE_SNAPSHOT => snapshot_promote(
            handle,
            contexts,
            &image_id,
            &record.global_image_id,
            promotion == PromotionState::Orphan,
            force,
        ),
        _ => -libc::EOPNOTSUPP,
    }
}

/// Whether a demote takes the exclusive-lock owner. Only an image with the
/// feature has a lock to take: snapshot mode demotes without one, while
/// journal mode refuses without the feature (the reference answers `-EINVAL`
/// before it touches the journal).
fn demote_takes_owner(mode: i32, exclusive_lock: bool) -> Result<bool, c_int> {
    if exclusive_lock {
        return Ok(true);
    }
    if mode == MODE_JOURNAL {
        return Err(-libc::EINVAL);
    }
    Ok(false)
}

/// The owned mirror sequence of the pinned `DemoteRequest`: acquire the
/// exclusive-lock owner, change the mirror role while it is held, then release
/// the owner so rbd-mirror can take the lock.
///
/// A failed acquisition returns before any role change, which is what keeps a
/// live owner's journal and feature state untouched. A failed role change
/// still releases — an owner leaked here would block the peer forever — and
/// the role error stays the reported one.
fn demote_sequence(
    acquire: impl FnOnce() -> c_int,
    demote: impl FnOnce() -> c_int,
    release: impl FnOnce() -> c_int,
) -> c_int {
    let status = acquire();
    if status != 0 {
        return status;
    }
    let result = demote();
    let released = release();
    if result != 0 {
        if released != 0 {
            diag!(
                "WARNING RBD mirror demote release failed ({released}); the demote error ({result}) stands"
            );
        }
        return result;
    }
    released
}

fn demote_impl(handle: &ImageHandle) -> c_int {
    let image_id = handle.observed.image_id.clone();
    let contexts = &handle._contexts;
    let record = match demote_gate(contexts, &image_id) {
        Ok(record) => record,
        Err(status) => return status,
    };
    // Peer requests are held with status 0 (empty ACK, requester retries)
    // for the whole demote, in both mirror modes.
    let _block = match block_transition_requests(handle, super::AdminOp::MirrorImageDemote) {
        Ok(block) => block,
        Err(status) => return status,
    };
    let features = match head_features(contexts, &image_id) {
        Ok(features) => features,
        Err(status) => return status,
    };
    let lock_owned = match demote_takes_owner(record.mode, features & FEATURE_EXCLUSIVE_LOCK != 0) {
        Ok(lock_owned) => lock_owned,
        Err(status) => return status,
    };
    let demote = || match record.mode {
        MODE_JOURNAL => journal_demote(contexts, &image_id),
        MODE_SNAPSHOT => snapshot_demote(handle, contexts, &image_id, &record.global_image_id),
        _ => -libc::EOPNOTSUPP,
    };
    // A snapshot-mode image without the feature has no owner to take or
    // release: the role change runs on its own, as the reference demotes it.
    if !lock_owned {
        return demote();
    }
    let writer = match handle.admin_writer(super::AdminOp::MirrorImageDemote) {
        Ok(writer) => writer,
        Err(status) => return status,
    };
    demote_sequence(
        || {
            let mut writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
            match acquire_snapshot_owner(&mut writer) {
                Ok(()) => 0,
                Err(status) => status,
            }
        },
        demote,
        || {
            writer
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .release_owner()
        },
    )
}

fn promote_impl_entry(image: *mut c_void, force: bool) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let writer = match handle.admin_writer(super::AdminOp::MirrorImagePromote) {
        Ok(writer) => writer,
        Err(status) => return status,
    };
    let _turn = match handle.activity.reserve_write() {
        Ok(turn) => turn,
        Err(status) => return status,
    };
    _turn.wait_turn();
    if let Some(selected) = handle.selected_view() {
        return promote_impl_entry(Arc::as_ptr(&selected).cast_mut().cast(), force);
    }
    // The transition clears the NON_PRIMARY bit of the handle's read-only mask
    // for its duration, so a writable handle on a NON_PRIMARY image is
    // accepted and becomes writable, and the state is re-derived on completion
    // (ffi-mirror-image-promote "Handle state of promote/demote").
    let _transition = match crate::flat_writer::MirrorTransition::begin(writer) {
        Ok(transition) => transition,
        Err(status) => return status,
    };
    promote_impl(handle, force)
}

fn demote_impl_entry(image: *mut c_void) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let writer = match handle.admin_writer(super::AdminOp::MirrorImageDemote) {
        Ok(writer) => writer,
        Err(status) => return status,
    };
    let _turn = match handle.activity.reserve_write() {
        Ok(turn) => turn,
        Err(status) => return status,
    };
    _turn.wait_turn();
    if let Some(selected) = handle.selected_view() {
        return demote_impl_entry(Arc::as_ptr(&selected).cast_mut().cast());
    }
    let _transition = match crate::flat_writer::MirrorTransition::begin(writer) {
        Ok(transition) => transition,
        Err(status) => return status,
    };
    demote_impl(handle)
}

/// Promote an opened mirrored image to primary.
///
/// # Safety
/// `image` is a live, writable image handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_image_promote(image: *mut c_void, force: bool) -> c_int {
    promote_impl_entry(image, force)
}

/// Demote an opened primary mirrored image.
///
/// # Safety
/// `image` is a live, writable image handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_image_demote(image: *mut c_void) -> c_int {
    demote_impl_entry(image)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The demote sequence is the pinned owned order: acquire the
    /// exclusive-lock owner, change the role, release. A refused acquisition
    /// (another client owns the lock) returns its error and runs no role step,
    /// so no `tag_create`, `set_features` or mirror-snapshot write happens —
    /// those live only in the role step.
    #[test]
    fn a_refused_owner_stops_the_demote_before_any_state_change() {
        let steps = std::cell::RefCell::new(Vec::new());
        let status = demote_sequence(
            || {
                steps.borrow_mut().push("acquire");
                -libc::EROFS
            },
            || {
                steps.borrow_mut().push("demote");
                0
            },
            || {
                steps.borrow_mut().push("release");
                0
            },
        );
        assert_eq!(status, -libc::EROFS);
        assert_eq!(steps.into_inner(), ["acquire"]);
    }

    /// With the lock free the role change runs once and the owner is released
    /// for rbd-mirror.
    #[test]
    fn a_free_owner_demotes_and_releases() {
        let steps = std::cell::RefCell::new(Vec::new());
        let status = demote_sequence(
            || {
                steps.borrow_mut().push("acquire");
                0
            },
            || {
                steps.borrow_mut().push("demote");
                0
            },
            || {
                steps.borrow_mut().push("release");
                0
            },
        );
        assert_eq!(status, 0);
        assert_eq!(steps.into_inner(), ["acquire", "demote", "release"]);
    }

    /// A failed role change still releases the owner (a leaked owner would
    /// block the peer forever) and reports the role error.
    #[test]
    fn a_failed_role_change_still_releases_the_owner() {
        let steps = std::cell::RefCell::new(Vec::new());
        let status = demote_sequence(
            || 0,
            || {
                steps.borrow_mut().push("demote");
                -libc::EIO
            },
            || {
                steps.borrow_mut().push("release");
                0
            },
        );
        assert_eq!(status, -libc::EIO);
        assert_eq!(steps.into_inner(), ["demote", "release"]);
    }

    /// RBDMG2-1 (RBD-4): only an image with the exclusive-lock feature has an
    /// owner to take. A snapshot-mode image without the feature demotes
    /// without one (stock demotes without a lock), a journal-mode image
    /// without it stays `-EINVAL`.
    #[test]
    fn demote_takes_the_owner_only_with_the_exclusive_lock_feature() {
        assert_eq!(demote_takes_owner(MODE_SNAPSHOT, true), Ok(true));
        assert_eq!(demote_takes_owner(MODE_SNAPSHOT, false), Ok(false));
        assert_eq!(demote_takes_owner(MODE_JOURNAL, true), Ok(true));
        assert_eq!(
            demote_takes_owner(MODE_JOURNAL, false),
            Err(-libc::EINVAL),
            "journal mode needs the owner and refuses without the feature"
        );
    }

    #[test]
    fn forced_promotion_breaks_even_an_orphan_predecessor_chain() {
        for owner in [LOCAL_MIRROR_UUID, ORPHAN_MIRROR_UUID, &b"remote"[..]] {
            assert_eq!(
                promotion_predecessor(owner, 17, true),
                JournalTagPredecessor {
                    mirror_uuid: LOCAL_MIRROR_UUID.to_vec(),
                    commit_valid: true,
                    tag_tid: 17,
                    entry_tid: 0,
                }
            );
        }
        assert_eq!(
            promotion_predecessor(ORPHAN_MIRROR_UUID, 17, false),
            JournalTagPredecessor {
                mirror_uuid: ORPHAN_MIRROR_UUID.to_vec(),
                commit_valid: true,
                tag_tid: 17,
                entry_tid: 1,
            }
        );
    }

    #[test]
    fn demote_promote_entry_has_the_pinned_layout() {
        let entry = enc_demote_promote_entry(0, 42);
        assert_eq!(
            u64::from_le_bytes(entry[0..8].try_into().unwrap()),
            JOURNAL_ENTRY_PREAMBLE
        );
        assert_eq!(entry[8], 1); // version
        assert_eq!(u64::from_le_bytes(entry[9..17].try_into().unwrap()), 0); // entry_tid
        assert_eq!(u64::from_le_bytes(entry[17..25].try_into().unwrap()), 42); // tag_tid
        let event_len = u32::from_le_bytes(entry[25..29].try_into().unwrap()) as usize;
        assert_eq!(event_len, 24);
        // Event frame: v5/compat1, body = event type 13 only.
        assert_eq!(entry[29], 5);
        assert_eq!(entry[30], 1);
        assert_eq!(u32::from_le_bytes(entry[31..35].try_into().unwrap()), 4);
        assert_eq!(u32::from_le_bytes(entry[35..39].try_into().unwrap()), 13);
        // Separate metadata frame: v1/compat1, raw utime_t (sec, nsec) = zero.
        assert_eq!(entry[39], 1);
        assert_eq!(entry[40], 1);
        assert_eq!(u32::from_le_bytes(entry[41..45].try_into().unwrap()), 8);
        assert_eq!(entry[45..53], [0u8; 8]);
        // Raw CRC32C (seed zero) over every preceding byte.
        let stored = u32::from_le_bytes(entry[53..57].try_into().unwrap());
        assert_eq!(stored, 0xa7d7_83e2);
        assert_eq!(entry.len(), 57);
    }

    #[test]
    fn commit_positions_prune_to_one_per_splay_offset() {
        let positions = prune_commit_positions(
            &[
                JournalObjectPosition {
                    object_number: 7,
                    tag_tid: 3,
                    entry_tid: 0,
                },
                JournalObjectPosition {
                    object_number: 6,
                    tag_tid: 3,
                    entry_tid: 0,
                },
                JournalObjectPosition {
                    object_number: 5,
                    tag_tid: 3,
                    entry_tid: 0,
                },
                JournalObjectPosition {
                    object_number: 2,
                    tag_tid: 2,
                    entry_tid: 1,
                },
            ],
            JournalObjectPosition {
                object_number: 8,
                tag_tid: 4,
                entry_tid: 0,
            },
            4,
        );
        // 8 % 4 = 0 replaces nothing unseen; 7 % 4 = 3, 6 % 4 = 2,
        // 5 % 4 = 1, and 2 % 4 = 2 is pruned.
        assert_eq!(
            positions,
            vec![
                JournalObjectPosition {
                    object_number: 8,
                    tag_tid: 4,
                    entry_tid: 0,
                },
                JournalObjectPosition {
                    object_number: 7,
                    tag_tid: 3,
                    entry_tid: 0,
                },
                JournalObjectPosition {
                    object_number: 6,
                    tag_tid: 3,
                    entry_tid: 0,
                },
                JournalObjectPosition {
                    object_number: 5,
                    tag_tid: 3,
                    entry_tid: 0,
                },
            ]
        );
    }

    #[test]
    fn promote_and_demote_reject_a_null_handle() {
        assert_eq!(
            unsafe { rbd_mirror_image_promote(std::ptr::null_mut(), false) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_mirror_image_demote(std::ptr::null_mut()) },
            -libc::EINVAL
        );
    }
}
