// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! One staged removal path for public, forwarded and group snapshots.
//! Callers retain their actual image activity/write turn through publication.
//! Upstream RPCs and full parent removal execute without the child writer mutex.

use crate::{
    flat_writer::{CommittedUpdate, FlatImageWriter},
    image_api::{context_errno, read_errno},
    rados_context::RadosContextPair,
    writer_recovery::TemporaryWriter,
};
use rustyrados::diag;
use rustyrbd::{ChildImageSpec, ParentSpec, SnapshotNamespace};
use std::{ffi::CString, sync::Mutex};

pub(crate) enum Target<'a> {
    UserName(&'a [u8]),
    NamespaceName(&'a [u8], &'a SnapshotNamespace),
    Forwarded(&'a [u8], &'a SnapshotNamespace, u64),
    Id(u64, &'a SnapshotNamespace),
}

pub(crate) enum Prepared {
    Complete(CommittedUpdate),
    Pending(Box<Removal>),
}

/// The owned watch permit survives unlocked upstream work. A plan cannot be
/// reused after another mutation or a change in the real owner/watch epoch.
pub(crate) struct Removal {
    pub(crate) id: u64,
    /// The namespace selected before trash conversion.
    pub(crate) namespace: SnapshotNamespace,
    pub(crate) identity: ParentSpec,
    pub(crate) generation: u64,
    pub(crate) expected_owner: Option<u64>,
    pub(crate) permit: crate::rados_context::WritePermit,
    pub(crate) upstream: Option<Upstream>,
}

pub(crate) fn is_orphan_mirror(namespace: &SnapshotNamespace) -> bool {
    matches!(
        namespace,
        SnapshotNamespace::Mirror {
            state: 2 | 3,
            primary_mirror_uuid,
            primary_snap_id,
            ..
        } if primary_mirror_uuid.is_empty() && *primary_snap_id == opwire::NOSNAP
    )
}

fn mirror_state_object(image_id: &[u8], snapshot_id: u64, index: u32) -> Result<CString, i32> {
    let image_id = std::str::from_utf8(image_id).map_err(|_| -libc::EINVAL)?;
    CString::new(format!(
        "rbd_mirror_snapshot.{image_id}.{snapshot_id}.{index}"
    ))
    .map_err(|_| -libc::EINVAL)
}

fn mirror_state_object_count(bytes: &[u8]) -> u32 {
    let mut count = 1;
    let decoded = denc::Decoder::new(bytes).versioned(1, |header, _version| {
        count = header.u32()?;
        Ok(())
    });
    if decoded.is_err() {
        diag!("WARNING RBD mirror snapshot state header decode failed; using object count {count}");
    }
    count.max(1)
}

pub(crate) fn remove_mirror_state(
    contexts: &RadosContextPair,
    image_id: &[u8],
    snapshot_id: u64,
) -> Result<(), i32> {
    remove_mirror_state_with(
        image_id,
        snapshot_id,
        |object| contexts.read_pool_object(object),
        |object| contexts.remove_pool_object(object),
    )
}

fn remove_mirror_state_with(
    image_id: &[u8],
    snapshot_id: u64,
    read: impl FnOnce(&CString) -> Result<Option<Vec<u8>>, i32>,
    mut remove: impl FnMut(&CString) -> i32,
) -> Result<(), i32> {
    let first = mirror_state_object(image_id, snapshot_id, 0)?;
    let bytes = read(&first)?.ok_or(-libc::ENOENT)?;
    let count = mirror_state_object_count(&bytes);
    for index in (0..count).rev() {
        let object = mirror_state_object(image_id, snapshot_id, index)?;
        let status = remove(&object);
        if status != 0 && status != -libc::ENOENT {
            return Err(status);
        }
    }
    Ok(())
}

pub(crate) fn clean_mirror_state_before_retirement(
    namespace: &SnapshotNamespace,
    clean_state: Result<(), i32>,
    retire_snapshot: impl FnOnce() -> Result<(), i32>,
) -> Result<(), i32> {
    if matches!(namespace, SnapshotNamespace::Mirror { .. }) && !is_orphan_mirror(namespace) {
        clean_state?;
    }
    retire_snapshot()
}

pub(crate) struct Upstream {
    pub(crate) parent: ParentSpec,
    pub(crate) contexts: RadosContextPair,
    /// v1 uses CHILD metadata context; v2 uses PARENT metadata context.
    pub(crate) clone_v2: bool,
    pub(crate) child: ChildImageSpec,
}

/// Merge a removed snapshot map when it is trustworthy. Every uncertain map
/// outcome degrades the actual successor before the removed map is deleted.
pub(crate) trait ObjectMapRemovalProvider {
    fn merge(&mut self, successor: Option<u64>, bytes: &[u8]) -> i32;
    fn invalidate_successor(&mut self, successor: Option<u64>, fast_diff: bool) -> i32;
    fn delete_removed_map(&mut self) -> i32;
}

pub(crate) fn snapshot_successor(ids: &[u64], removed: u64) -> Option<u64> {
    ids.iter().copied().filter(|id| *id > removed).min()
}

pub(crate) fn finish_object_map_removal(
    map: Result<Vec<u8>, i32>,
    removed_map_valid: Result<bool, ()>,
    successor: Option<u64>,
    fast_diff: bool,
    provider: &mut impl ObjectMapRemovalProvider,
) -> i32 {
    let bytes = match map {
        // Missing means an earlier attempt already completed the map stage.
        Err(status) if status == -libc::ENOENT => return 0,
        Err(_) => return finish_invalid_map(provider, successor, fast_diff),
        Ok(bytes) => bytes,
    };
    match removed_map_valid {
        Ok(true) => {}
        Ok(false) | Err(()) => {
            return finish_invalid_map(provider, successor, fast_diff);
        }
    }
    let status = provider.merge(successor, &bytes);
    if status != 0 && status != -libc::ENOENT {
        return finish_invalid_map(provider, successor, fast_diff);
    }
    remove_removed_map(provider)
}

fn finish_invalid_map(
    provider: &mut impl ObjectMapRemovalProvider,
    successor: Option<u64>,
    fast_diff: bool,
) -> i32 {
    let status = provider.invalidate_successor(successor, fast_diff);
    if status != 0 {
        return status;
    }
    remove_removed_map(provider)
}

fn remove_removed_map(provider: &mut impl ObjectMapRemovalProvider) -> i32 {
    match provider.delete_removed_map() {
        status if status == -libc::ENOENT => 0,
        status => status,
    }
}

pub(crate) fn remove(
    writer: &Mutex<FlatImageWriter>,
    target: Target<'_>,
) -> Result<CommittedUpdate, i32> {
    remove_with_chain(writer, target, &mut Vec::new())
}

/// Remove one snapshot record of a format-1 image: class `rbd.snap_remove`
/// (`string name`) on the header object `<name>.rbd`, then release the
/// self-managed pool snapshot ID.
///
/// This is the ONE format-1 snapshot removal (deviation D2, lead 2026-11-09):
/// the header record goes first, so a crash or a failed release never leaves a
/// listed snapshot whose clones the OSD already trims. Stock releases first
/// (spec "Snapshot remove", stock order). A release failure after a successful
/// header removal leaks an untrimmed pool snapshot ID: it is reported as a
/// WARNING and the removal succeeds. A header error is returned and the ID is
/// kept (the snapshot is still listed and its data still exists).
///
/// `image` addresses the header object (`ImageRef::header_object_name`), so
/// the migration source cleanup (WP-7 S4) can call the same implementation.
pub(crate) fn remove_legacy_snapshot(
    contexts: &mut RadosContextPair,
    image: &rustyrbd::migration_terminal::ImageRef,
    id: u64,
    name: &[u8],
) -> Result<(), i32> {
    let object = CString::new(image.header_object_name()).map_err(|_| -libc::EINVAL)?;
    let length = u32::try_from(name.len()).map_err(|_| -libc::E2BIG)?;
    let mut input = Vec::with_capacity(4 + name.len());
    input.extend_from_slice(&length.to_le_bytes());
    input.extend_from_slice(name);
    let status = contexts.write_metadata_class_object(&object, c"rbd", c"snap_remove", &input);
    if status != 0 {
        return Err(status);
    }
    let released = contexts.release_data_snapshot(id);
    if released != 0 {
        diag!(
            "WARNING SNAPSHOT ID LEAK object={} id={id} status={released} (format-1 header record removed; the pool snapshot id stays untrimmed)",
            object.to_string_lossy()
        );
    }
    Ok(())
}

fn remove_with_chain(
    writer: &Mutex<FlatImageWriter>,
    target: Target<'_>,
    chain: &mut Vec<ParentSpec>,
) -> Result<CommittedUpdate, i32> {
    {
        // One journal operation covers the trash marker, the upstream detach
        // and the child retirement (spec "Op events", hook 7).
        let mut current = writer.lock().unwrap_or_else(|p| p.into_inner());
        if current.journal_is_open() {
            return current.journaled_remove(target, chain);
        }
    }
    let prepared = writer
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .prepare_snapshot_removal(target)?;
    let mut plan = match prepared {
        Prepared::Complete(update) => return Ok(update),
        Prepared::Pending(plan) => *plan,
    };
    let upstream = plan.upstream.take();
    let admission = writer
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .validate_snapshot_removal(&plan);
    let status = admission.and_then(|()| {
        if let Some(upstream) = upstream {
            if chain.contains(&plan.identity)
                || upstream.parent == plan.identity
                || chain.contains(&upstream.parent)
            {
                Err(-libc::ELOOP)
            } else {
                chain.push(plan.identity.clone());
                let result = upstream.detach(chain);
                chain.pop();
                result
            }
        } else {
            Ok(())
        }
    });
    writer
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .finish_snapshot_removal(plan, status)
}

/// Retire snapshots of `image_id` through one temporary skip-parent owner
/// whose journal policy is disabled. Returns one status per attempted target;
/// stops after the first status other than success, ENOENT or EBUSY (a
/// snapshot still referenced by clones). The owner closes even after failure:
/// accepted work and its publication finish before the caller continues.
pub(crate) fn remove_with_temporary_owner(
    contexts: &RadosContextPair,
    image_id: &[u8],
    targets: &[(Vec<u8>, SnapshotNamespace)],
    chain: &mut Vec<ParentSpec>,
) -> Result<Vec<i32>, i32> {
    let owner_contexts = contexts.duplicate_metadata_pair().map_err(context_errno)?;
    let writer = FlatImageWriter::open_parent_snapshot_cleanup(owner_contexts, image_id)
        .map_err(|refusal| refusal.errno())?;
    let block = writer.block_parent_cleanup_requests()?;
    let owner = TemporaryWriter::new(writer);
    let mut statuses = Vec::with_capacity(targets.len());
    for (name, namespace) in targets {
        let status = owner.metadata_operation(
            |writer, _operation_permit| {
                remove_with_chain(writer, Target::NamespaceName(name, namespace), chain)
            },
            || contexts.notify_committed_image_update(image_id),
        );
        statuses.push(status);
        if status != 0 && status != -libc::ENOENT && status != -libc::EBUSY {
            break;
        }
    }
    let closed = owner.close();
    drop(block);
    if closed != 0 {
        diag!("WARNING RBD temporary snapshot owner close failed ({closed})");
    }
    Ok(statuses)
}

impl Upstream {
    pub(crate) fn detach(mut self, chain: &mut Vec<ParentSpec>) -> Result<(), i32> {
        let status = if self.clone_v2 {
            let input = rustyrbd::child_link_input(self.parent.snapshot_id, &self.child)
                .map_err(|_| -libc::E2BIG)?;
            self.contexts.write_header_class_in(
                &self.parent.image_id,
                c"rbd",
                c"child_detach",
                &input,
            )
        } else {
            let mut input = (self.parent.pool as u64).to_le_bytes().to_vec();
            let parent_len = u32::try_from(self.parent.image_id.len()).map_err(|_| -libc::E2BIG)?;
            let child_len = u32::try_from(self.child.image_id.len()).map_err(|_| -libc::E2BIG)?;
            input.extend_from_slice(&parent_len.to_le_bytes());
            input.extend_from_slice(&self.parent.image_id);
            input.extend_from_slice(&self.parent.snapshot_id.to_le_bytes());
            input.extend_from_slice(&child_len.to_le_bytes());
            input.extend_from_slice(&self.child.image_id);
            self.contexts.write_metadata_class_object(
                c"rbd_children",
                c"rbd",
                c"remove_child",
                &input,
            )
        };
        if status != 0 && status != -libc::ENOENT {
            return Err(status);
        }
        if self.clone_v2 {
            // Inspection/cleanup errors after successful detach are explicitly
            // best effort. No standalone parent update accompanies detach.
            if let Err(status) = self.cleanup_parent(chain) {
                diag!("WARNING RBD parent snapshot cleanup failed ({status})");
            }
        }
        Ok(())
    }

    fn cleanup_parent(&mut self, chain: &mut Vec<ParentSpec>) -> Result<(), i32> {
        let snapshot = self
            .contexts
            .observe_snapshot_info_allocated(&self.parent.image_id, self.parent.snapshot_id)
            .map_err(read_errno)?
            .value;
        if snapshot.child_count != 0
            || !matches!(snapshot.namespace, SnapshotNamespace::Trash { .. })
        {
            return Ok(());
        }
        let result = remove_with_temporary_owner(
            &self.contexts,
            &self.parent.image_id,
            &[(snapshot.name, snapshot.namespace)],
            chain,
        )?[0];
        if result != 0 && result != -libc::ENOENT {
            return Err(result);
        }
        // Re-observe after close: full trash removal owns its own parent
        // lifecycle and independently refuses a snapshot created concurrently.
        let header = self
            .contexts
            .observe_header(&self.parent.image_id, false)
            .map_err(read_errno)?;
        let head = self
            .contexts
            .observe_head_allocated(header, &self.parent.image_id)
            .map_err(|_| -libc::EIO)?;
        if !head.snap_context().ids.is_empty() {
            return Ok(());
        }
        crate::image_api::trash_write::remove_expired_user_parent(
            &self.contexts,
            &self.parent.image_id,
        )
    }
}

#[cfg(test)]
mod mirror_state_tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    fn mirror(state: u8, primary_uuid: &[u8], primary_snap_id: u64) -> SnapshotNamespace {
        SnapshotNamespace::Mirror {
            state,
            complete: true,
            peer_uuids: Vec::new(),
            primary_mirror_uuid: primary_uuid.to_vec(),
            primary_snap_id,
            last_copied_object_number: 0,
            snap_seqs: Vec::new(),
        }
    }

    #[test]
    fn orphan_requires_both_nonprimary_state_and_empty_primary_identity() {
        assert!(is_orphan_mirror(&mirror(2, b"", opwire::NOSNAP)));
        assert!(is_orphan_mirror(&mirror(3, b"", opwire::NOSNAP)));
        assert!(!is_orphan_mirror(&mirror(0, b"", opwire::NOSNAP)));
        assert!(!is_orphan_mirror(&mirror(2, b"peer", opwire::NOSNAP)));
        assert!(!is_orphan_mirror(&mirror(2, b"", 7)));
        assert!(!is_orphan_mirror(&SnapshotNamespace::Trash {
            original_name: b"s".to_vec(),
            original_namespace_type: 3,
        }));
    }

    #[test]
    fn mirror_state_header_count_defaults_to_one_on_decode_failure_or_zero() {
        let mut valid = denc::Encoder::new();
        valid.versioned(1, 1, |header| header.u32(5)).unwrap();
        assert_eq!(mirror_state_object_count(&valid.into_vec()), 5);
        let mut zero = denc::Encoder::new();
        zero.versioned(1, 1, |header| header.u32(0)).unwrap();
        assert_eq!(mirror_state_object_count(&zero.into_vec()), 1);
        assert_eq!(mirror_state_object_count(&[1, 1, 4, 0, 0, 0, 1]), 1);
    }

    fn state_header(version: u8, compat: u8, count: u32, trailing_body: &[u8]) -> Vec<u8> {
        let mut body = count.to_le_bytes().to_vec();
        body.extend_from_slice(trailing_body);
        let mut frame = vec![version, compat];
        frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
        frame.extend_from_slice(&body);
        frame
    }

    #[test]
    fn mirror_state_header_obeys_version_compat_and_frame_bounds() {
        assert_eq!(mirror_state_object_count(&state_header(1, 1, 7, &[])), 7);
        assert_eq!(mirror_state_object_count(&state_header(1, 0, 8, &[])), 8);
        assert_eq!(mirror_state_object_count(&state_header(1, 2, 9, &[])), 1);
        assert_eq!(mirror_state_object_count(&state_header(0, 1, 10, &[])), 10);
        assert_eq!(mirror_state_object_count(&state_header(2, 1, 11, &[])), 11);
        assert_eq!(mirror_state_object_count(&[1, 1, 4, 0, 0, 0, 5]), 1);
        assert_eq!(mirror_state_object_count(&[1, 1, 4]), 1);
    }

    #[test]
    fn mirror_state_header_keeps_decoded_count_and_skips_versioned_trailing_bytes() {
        assert_eq!(
            mirror_state_object_count(&state_header(1, 1, 5, &[0xaa, 0xbb])),
            5
        );
        let mut frame = state_header(1, 1, 6, &[]);
        frame.extend_from_slice(&[0xcc, 0xdd]);
        assert_eq!(mirror_state_object_count(&frame), 6);
    }

    #[test]
    fn partial_provider_cleanup_failure_preserves_retirement_and_retries() {
        let image_id = b"image-id";
        let snapshot_id = 42;
        let namespace = mirror(0, b"", opwire::NOSNAP);
        let first = mirror_state_object(image_id, snapshot_id, 0).unwrap();
        let second = mirror_state_object(image_id, snapshot_id, 1).unwrap();
        let store = RefCell::new(std::collections::BTreeMap::from([
            (
                first.to_string_lossy().into_owned(),
                state_header(1, 1, 2, &[]),
            ),
            (second.to_string_lossy().into_owned(), b"chunk-one".to_vec()),
        ]));
        let fail_first_remove = Cell::new(true);
        let events = RefCell::new(Vec::new());

        let attempt = || {
            let clean_state = remove_mirror_state_with(
                image_id,
                snapshot_id,
                |object| {
                    let name = object.to_string_lossy().into_owned();
                    Ok(store.borrow().get(&name).cloned())
                },
                |object| {
                    let name = object.to_string_lossy().into_owned();
                    events.borrow_mut().push(format!("remove:{name}"));
                    if name.ends_with(".0") && fail_first_remove.replace(false) {
                        return -libc::EIO;
                    }
                    if store.borrow_mut().remove(&name).is_some() {
                        0
                    } else {
                        -libc::ENOENT
                    }
                },
            );
            clean_mirror_state_before_retirement(&namespace, clean_state, || {
                events.borrow_mut().push("release-data".to_owned());
                events.borrow_mut().push("remove-header".to_owned());
                Ok(())
            })
        };

        assert_eq!(attempt(), Err(-libc::EIO));
        assert!(
            store
                .borrow()
                .contains_key(&first.to_string_lossy().to_string())
        );
        assert!(
            !store
                .borrow()
                .contains_key(&second.to_string_lossy().to_string())
        );
        assert!(
            !events
                .borrow()
                .iter()
                .any(|event| event == "release-data" || event == "remove-header")
        );

        assert_eq!(attempt(), Ok(()));
        assert!(store.borrow().is_empty());
        assert_eq!(
            events
                .borrow()
                .iter()
                .filter(
                    |event| event.as_str() == "release-data" || event.as_str() == "remove-header"
                )
                .cloned()
                .collect::<Vec<_>>(),
            ["release-data", "remove-header"]
        );
    }

    #[test]
    fn mirror_state_names_use_decimal_snapshot_and_index() {
        assert_eq!(
            mirror_state_object(b"image-id", 42, 3).unwrap().to_bytes(),
            b"rbd_mirror_snapshot.image-id.42.3"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{ObjectMapRemovalProvider, finish_object_map_removal, snapshot_successor};

    #[derive(Debug, PartialEq, Eq)]
    enum Event {
        Merge(Option<u64>),
        Invalidate(Option<u64>, bool),
        Delete,
    }

    #[derive(Default)]
    struct Provider {
        events: Vec<Event>,
        merge_status: i32,
        invalidate_status: i32,
        delete_status: i32,
    }

    impl ObjectMapRemovalProvider for Provider {
        fn merge(&mut self, successor: Option<u64>, _: &[u8]) -> i32 {
            self.events.push(Event::Merge(successor));
            self.merge_status
        }

        fn invalidate_successor(&mut self, successor: Option<u64>, fast_diff: bool) -> i32 {
            self.events.push(Event::Invalidate(successor, fast_diff));
            self.invalidate_status
        }

        fn delete_removed_map(&mut self) -> i32 {
            self.events.push(Event::Delete);
            self.delete_status
        }
    }

    #[test]
    fn missing_removed_map_is_already_cleaned() {
        let mut provider = Provider::default();
        let status =
            finish_object_map_removal(Err(-libc::ENOENT), Ok(true), None, true, &mut provider);
        assert_eq!(status, 0);
        assert!(provider.events.is_empty());
    }

    #[test]
    fn uncertain_map_load_decode_or_removed_flags_invalidates_before_delete() {
        for (map, valid) in [
            (Err(-libc::EIO), Ok(true)),
            (Ok(vec![1, 2]), Ok(false)),
            (Ok(vec![1, 2]), Err(())),
        ] {
            let mut provider = Provider::default();
            let status = finish_object_map_removal(map, valid, Some(12), true, &mut provider);
            assert_eq!(status, 0);
            assert_eq!(
                provider.events,
                [Event::Invalidate(Some(12), true), Event::Delete]
            );
        }
    }

    #[test]
    fn merge_failure_invalidates_and_invalidation_failure_stops_deletion() {
        let mut provider = Provider {
            merge_status: -libc::EIO,
            invalidate_status: -libc::EACCES,
            ..Provider::default()
        };
        let status =
            finish_object_map_removal(Ok(vec![1]), Ok(true), Some(12), true, &mut provider);
        assert_eq!(status, -libc::EACCES);
        assert_eq!(
            provider.events,
            [Event::Merge(Some(12)), Event::Invalidate(Some(12), true)]
        );
    }

    #[test]
    fn merge_enoent_is_idempotent_and_deletes_removed_map() {
        let mut provider = Provider {
            merge_status: -libc::ENOENT,
            delete_status: -libc::ENOENT,
            ..Provider::default()
        };
        let status = finish_object_map_removal(Ok(vec![1]), Ok(true), None, true, &mut provider);
        assert_eq!(status, 0);
        assert_eq!(provider.events, [Event::Merge(None), Event::Delete]);
    }

    #[test]
    fn full_snap_context_selects_first_greater_id_and_head_when_absent() {
        let ids = [2, 8, 11, 15];
        assert_eq!(snapshot_successor(&ids, 8), Some(11));
        assert_eq!(snapshot_successor(&ids, 15), None);
        let mut provider = Provider {
            merge_status: -libc::EIO,
            ..Provider::default()
        };
        let status = finish_object_map_removal(
            Ok(vec![7]),
            Ok(true),
            snapshot_successor(&ids, 8),
            true,
            &mut provider,
        );
        assert_eq!(status, 0);
        assert_eq!(
            provider.events,
            [
                Event::Merge(Some(11)),
                Event::Invalidate(Some(11), true),
                Event::Delete
            ]
        );
    }

    #[test]
    fn head_authority_loss_after_failed_merge_never_deletes_removed_map() {
        let mut provider = Provider {
            merge_status: -libc::EIO,
            invalidate_status: -libc::EBUSY,
            ..Provider::default()
        };
        let status = finish_object_map_removal(Ok(vec![7]), Ok(true), None, false, &mut provider);
        assert_eq!(status, -libc::EBUSY);
        assert_eq!(
            provider.events,
            [Event::Merge(None), Event::Invalidate(None, false)]
        );
    }
}
