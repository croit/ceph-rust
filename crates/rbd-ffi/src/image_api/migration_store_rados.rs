// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The migration store read surface over `RadosContextPair` (ADR 0705 S4).
//!
//! The durable reads the terminal endpoint resolution observes, the import-only
//! terminal mutations (S5), the paired commit mutations (S7) and the paired
//! abort mutations (S8/S9) are implemented here. The paired prepare mutations
//! ([`MigrationStore`](rustyrbd::migration_store::MigrationStore)) come with
//! S6.

use super::mirror_image::dec_mirror_image_reply;
use super::trash_write::trash_list_all;
use super::{context_errno, head_errno, read_errno, snapshot_errno};
use crate::image_api::migration::{MigrationSpec, dec_migration_spec};
use crate::rados_context::image_list::FORMAT1_DIRECTORY_MAX;
use crate::rados_context::legacy_directory::{LEGACY_DIRECTORY_OBJECT, remove_name};
use crate::rados_context::{ClassReadError, LEGACY_HEADER_MAX_BYTES, RadosContextPair};
use rustyrados::diag;
use rustyrbd::migration_store::{
    ChildRef, DestinationImage, MigrationAbortStore, MigrationCommitStore, MigrationImportStore,
    MigrationStore, MigrationStoreRead, SnapshotInfo,
};
use rustyrbd::migration_terminal::{
    GroupRef, ImageFormat, ImageRef, MigrationRecord, MirrorState, PoolMode, TRASH_STATE_NORMAL,
    TRASH_STATE_RESTORING, TrashEntry,
};
use rustyrbd::{LegacyHeader, LegacyHeaderError};
use std::collections::BTreeMap;
use std::ffi::{CStr, CString, c_int};

const MIRRORING_OBJECT: &CStr = c"rbd_mirroring";

fn head_object_name(image_id: &[u8]) -> Result<CString, c_int> {
    let mut bytes = b"rbd_header.".to_vec();
    bytes.extend_from_slice(image_id);
    CString::new(bytes).map_err(|_| -libc::EINVAL)
}

/// The clone registration format of an existing child. It is a property of the
/// child (the CLONE_CHILD operation feature marks format 2), never of the
/// default for new clones: that default is "auto" and resolves to format 1 on a
/// cluster whose minimum client release predates Mimic.
fn registers_on_parent_header(op_features: Option<u64>) -> bool {
    op_features.unwrap_or(0) & crate::clone_copy_api::CLONE_CHILD_OP_FEATURE != 0
}

/// The header object of the reference: `rbd_header.<id>` for format 2,
/// `<name>.rbd` for format 1 ([`ImageRef::header_object_name`]). Every header
/// class call addresses it, so a format-1 image never builds `rbd_header.`.
fn header_object(image: &ImageRef) -> Result<CString, c_int> {
    CString::new(image.header_object_name()).map_err(|_| -libc::EINVAL)
}

/// Decode the `<name>.rbd` header object of a format-1 image: its order,
/// HEAD size and the snapshot records (ids, per-snapshot sizes and names).
/// This is the one format-1 header read of the migration store.
fn legacy_header(contexts: &RadosContextPair, image: &ImageRef) -> Result<LegacyHeader, i32> {
    let object = header_object(image)?;
    let bytes = contexts.read_metadata_object_to_end(&object, LEGACY_HEADER_MAX_BYTES)?;
    LegacyHeader::decode(&bytes).map_err(LegacyHeaderError::errno)
}

fn id_object_name(name: &[u8]) -> Result<CString, c_int> {
    let mut bytes = b"rbd_id.".to_vec();
    bytes.extend_from_slice(name);
    CString::new(bytes).map_err(|_| -libc::EINVAL)
}

fn from_spec(spec: MigrationSpec) -> MigrationRecord {
    MigrationRecord {
        header_type: spec.header_type,
        pool_id: spec.pool_id,
        pool_namespace: spec.pool_namespace,
        image_name: spec.image_name,
        image_id: spec.image_id,
        snap_seqs: spec.snap_seqs.into_iter().collect(),
        overlap: spec.overlap,
        flatten: spec.flatten,
        mirroring: spec.mirroring,
        state: spec.state,
        state_description: spec.state_description,
        mirror_image_mode: spec.mirror_image_mode,
        source_spec: spec.source_spec,
    }
}

impl MigrationStoreRead for RadosContextPair {
    fn read_record(&mut self, image: &ImageRef) -> Result<Option<MigrationRecord>, i32> {
        let peer = self.peer(image)?;
        let header = header_object(image)?;
        match peer.read_class_object_in(&header, c"rbd", c"migration_get", &[]) {
            Ok(reply) => Ok(Some(from_spec(dec_migration_spec(&reply)?))),
            // A header without the MIGRATING bit (format 2) or without the
            // migration marker (format 1) answers EINVAL; an absent header
            // answers ENOENT. Both mean "no record".
            Err(ClassReadError::Remote(status))
                if status == -libc::ENOENT || status == -libc::EINVAL =>
            {
                Ok(None)
            }
            Err(error) => Err(read_errno(error)),
        }
    }

    fn header_present(&mut self, image: &ImageRef) -> Result<bool, i32> {
        let peer = self.peer(image)?;
        let name = header_object(image)?;
        match peer.metadata_object_exists(&name) {
            0 => Ok(true),
            status if status == -libc::ENOENT => Ok(false),
            status => Err(status),
        }
    }

    fn image_features(&mut self, image: &ImageRef) -> Result<u64, i32> {
        // A format-1 header carries no feature mask: the source mask is 0.
        if image.is_v1() {
            return Ok(0);
        }
        let peer = self.peer(image)?;
        let mut input = opwire::NOSNAP.to_le_bytes().to_vec();
        input.push(0); // writable feature compatibility mask
        let header = header_object(image)?;
        let reply = peer
            .read_class_object_in(&header, c"rbd", c"get_features", &input)
            .map_err(read_errno)?;
        if reply.len() != 16 {
            return Err(-libc::EIO);
        }
        let bytes: [u8; 8] = reply[..8].try_into().map_err(|_| -libc::EIO)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn trash_list(&mut self) -> Result<Vec<TrashEntry>, i32> {
        trash_list_all(self).map(|records| {
            records
                .into_iter()
                .map(|record| TrashEntry {
                    id: record.image_id,
                    name: record.name,
                    source: record.source,
                    state: record.state,
                })
                .collect()
        })
    }

    fn directory_get(&mut self, name: &[u8]) -> Result<Option<Vec<u8>>, i32> {
        let name = CString::new(name).map_err(|_| -libc::EINVAL)?;
        match self.image_directory_id(&name) {
            Ok(id) => Ok(Some(id)),
            Err(status) if status == -libc::ENOENT => Ok(None),
            Err(status) => Err(status),
        }
    }

    fn directory_get_in(
        &mut self,
        pool_id: i64,
        namespace: &[u8],
        name: &[u8],
    ) -> Result<Option<Vec<u8>>, i32> {
        let name = CString::new(name).map_err(|_| -libc::EINVAL)?;
        let peer = self
            .for_pool_namespace(pool_id, namespace)
            .map_err(context_errno)?;
        match peer.image_directory_id(&name) {
            Ok(id) => Ok(Some(id)),
            Err(status) if status == -libc::ENOENT => Ok(None),
            Err(status) => Err(status),
        }
    }

    fn id_object_present(&mut self, image: &ImageRef) -> Result<bool, i32> {
        let peer = self.peer(image)?;
        let name = id_object_name(&image.name)?;
        match peer.metadata_object_exists(&name) {
            0 => Ok(true),
            status if status == -libc::ENOENT => Ok(false),
            status => Err(status),
        }
    }

    fn name_listed(&mut self, image: &ImageRef) -> Result<bool, i32> {
        // Format-1 names live in the `rbd_directory` data bytes; the read is
        // format-independent (a format-2 image is simply never listed there).
        let peer = self.peer(image)?;
        let data = match peer
            .read_metadata_object_to_end(LEGACY_DIRECTORY_OBJECT, FORMAT1_DIRECTORY_MAX)
        {
            Ok(data) => data,
            Err(status) if status == -libc::ENOENT => return Ok(false),
            Err(status) => return Err(status),
        };
        let names = rustyrbd::decode_legacy_directory(&data).map_err(|_| -libc::EIO)?;
        Ok(names.iter().any(|entry| entry.name == image.name))
    }

    fn group_of(&mut self, image: &ImageRef) -> Result<Option<GroupRef>, i32> {
        // A format-1 image has no group reference (spec Q7).
        if image.is_v1() {
            return Ok(None);
        }
        let peer = self.peer(image)?;
        let header = header_object(image)?;
        let reply = peer
            .read_class_object_in(&header, c"rbd", c"image_group_get", &[])
            .map_err(read_errno)?;
        let mut op = opwire::OsdOp::call(b"rbd", b"image_group_get", &[]);
        op.outdata = reply.into();
        let spec = rustyrbd::decode_image_group_query(0, vec![op]).map_err(|_| -libc::EIO)?;
        Ok(spec.map(|spec| GroupRef {
            pool_id: spec.pool,
            group_id: spec.group_id,
        }))
    }

    fn mirror_state(&mut self, image: &ImageRef) -> Result<MirrorState, i32> {
        // A format-1 image has no mirror record: the Q1 lookup with its empty
        // ID is a no-op, and the endpoint is never mirrored (D3/V1-4).
        if image.is_v1() {
            return Ok(MirrorState::default());
        }
        let peer = self.peer(image)?;
        let input = super::wire::enc_string_input(&image.id)?;
        match peer.read_class_object_in(MIRRORING_OBJECT, c"rbd", c"mirror_image_get", &input) {
            Ok(reply) => {
                let record = dec_mirror_image_reply(&reply)?;
                Ok(MirrorState {
                    record_present: true,
                    enabled: record.state == 1,
                    mode: record.mode as u8,
                })
            }
            Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => {
                Ok(MirrorState::default())
            }
            Err(error) => Err(read_errno(error)),
        }
    }

    fn pool_mirror_mode(&mut self, pool_id: i64) -> Result<PoolMode, i32> {
        let peer = self
            .for_pool_namespace(pool_id, self.metadata_location().1)
            .map_err(context_errno)?;
        match super::mirror_pool::read_mirror_mode(&peer)? {
            super::mirror_pool::MODE_DISABLED => Ok(PoolMode::Disabled),
            super::mirror_pool::MODE_IMAGE => Ok(PoolMode::Image),
            super::mirror_pool::MODE_POOL => Ok(PoolMode::Pool),
            super::mirror_pool::MODE_INIT_ONLY => Ok(PoolMode::InitOnly),
            _ => Err(-libc::EINVAL),
        }
    }

    fn children_of(&mut self, image: &ImageRef, snapshot_id: u64) -> Result<Vec<ChildRef>, i32> {
        // A format-1 image has no LAYERING and can never be a parent (spec Q9).
        if image.is_v1() {
            return Ok(Vec::new());
        }
        let peer = self.peer(image)?;
        let input = rustyrbd::children_list_input(snapshot_id);
        let header = header_object(image)?;
        // Clone format 2: registered on the parent header.
        let mut children: Vec<ChildRef> =
            match peer.read_class_object_in(&header, c"rbd", c"children_list", &input) {
                Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => Vec::new(),
                Err(error) => return Err(read_errno(error)),
                Ok(reply) => rustyrbd::decode_children_list_reply(&reply)
                    .map_err(|_| -libc::EIO)?
                    .into_iter()
                    .map(|child| ChildRef {
                        pool_id: child.pool,
                        namespace: child.namespace,
                        image_id: child.image_id,
                    })
                    .collect(),
            };
        // Clone format 1: registered in the `rbd_children` object of the child's
        // pool; a parent can carry children of both generations.
        let pools = self.pool_list().map_err(context_errno)?;
        let v1 = super::children::v1_registrations(
            self,
            image.pool_id,
            &image.namespace,
            &image.id,
            snapshot_id,
            &pools,
        )?;
        children.extend(v1.into_iter().map(|(pool_id, image_id)| ChildRef {
            pool_id,
            namespace: image.namespace.clone(),
            image_id,
        }));
        Ok(children)
    }

    fn snapshots(&mut self, image: &ImageRef) -> Result<Vec<SnapshotInfo>, i32> {
        if image.is_v1() {
            // The snapshot array lives in the `<name>.rbd` header object; every
            // format-1 snapshot is USER and keeps its own stored size (spec Q5).
            let peer = self.peer(image)?;
            let header = legacy_header(&peer, image)?;
            let mut snapshots: Vec<SnapshotInfo> = header
                .snapshots
                .iter()
                .map(|snapshot| SnapshotInfo {
                    id: snapshot.id,
                    name: snapshot.name.clone(),
                    size: snapshot.image_size,
                    user: true,
                })
                .collect();
            snapshots.sort_by_key(|snapshot| snapshot.id);
            return Ok(snapshots);
        }
        let mut peer = self.peer(image)?;
        let observed = peer
            .observe_read_only_head_by_id_allocated(image.id.clone())
            .map_err(head_errno)?;
        let mut snapshots = Vec::new();
        for &id in &observed.head.snap_context().ids {
            let info = peer
                .observe_snapshot_info_allocated(&image.id, id)
                .map_err(read_errno)?
                .value;
            snapshots.push(SnapshotInfo {
                id,
                name: info.name,
                size: info.image_size,
                user: info.namespace == rustyrbd::SnapshotNamespace::User,
            });
        }
        Ok(snapshots)
    }

    fn snapshot_exists(&mut self, image: &ImageRef, id: u64) -> Result<bool, i32> {
        if image.is_v1() {
            return Ok(self
                .snapshots(image)?
                .iter()
                .any(|snapshot| snapshot.id == id));
        }
        let mut peer = self.peer(image)?;
        let observed = peer
            .observe_read_only_head_by_id_allocated(image.id.clone())
            .map_err(head_errno)?;
        Ok(observed.head.snap_context().ids.contains(&id))
    }

    fn head_parent_present(&mut self, image: &ImageRef) -> Result<bool, i32> {
        // A format-1 header has no parent field (spec "Snapshot mapping").
        if image.is_v1() {
            return Ok(false);
        }
        let mut peer = self.peer(image)?;
        let observed = peer
            .observe_read_only_head_by_id_allocated(image.id.clone())
            .map_err(head_errno)?;
        Ok(observed.head.parent_overlap().is_some())
    }

    fn snapshot_parent_present(&mut self, image: &ImageRef, id: u64) -> Result<bool, i32> {
        if image.is_v1() {
            return Ok(false);
        }
        let mut peer = self.peer(image)?;
        let observed = peer
            .observe_read_only_head_by_id_allocated(image.id.clone())
            .map_err(head_errno)?;
        let snapshot = peer
            .observe_snapshot_allocated(&observed.head, &image.id, id)
            .map_err(snapshot_errno)?;
        Ok(snapshot.parent_overlap().is_some())
    }
}

impl RadosContextPair {
    /// An owned metadata pair for the image's pool and namespace.
    pub(crate) fn peer(&self, image: &ImageRef) -> Result<RadosContextPair, c_int> {
        self.for_pool_namespace(image.pool_id, &image.namespace)
            .map_err(context_errno)
    }
}

impl MigrationImportStore for RadosContextPair {
    fn set_record_state(
        &mut self,
        image: &ImageRef,
        state: u8,
        description: &[u8],
    ) -> Result<(), i32> {
        let mut peer = self.peer(image)?;
        let mut payload = vec![state];
        let Ok(length) = u32::try_from(description.len()) else {
            return Err(-libc::E2BIG);
        };
        payload.extend_from_slice(&length.to_le_bytes());
        payload.extend_from_slice(description);
        let header = header_object(image)?;
        let status =
            peer.write_metadata_class_object(&header, c"rbd", c"migration_set_state", &payload);
        if status != 0 { Err(status) } else { Ok(()) }
    }

    fn remove_record(&mut self, image: &ImageRef) -> Result<(), i32> {
        let mut peer = self.peer(image)?;
        let header = header_object(image)?;
        let status = peer.write_metadata_class_object(&header, c"rbd", c"migration_remove", &[]);
        // A missing key returns before touching the MIGRATING bit (K1/B12). The
        // class method selects the format-1 branch by the absent `features`
        // key and restores the ordinary v1 magic instead.
        if status != 0 && status != -libc::ENOENT {
            return Err(status);
        }
        // Notify the header so open clients refresh the dropped record.
        let notify = peer.notify_committed_image_object(&header);
        if notify != 0 { Err(notify) } else { Ok(()) }
    }

    fn mirror_enable(&mut self, image: &ImageRef, mode: u8) -> Result<(), i32> {
        // Idempotent: an already enabled record in the same mode is the
        // resumable step (B10 may have enabled it), another mode is refused.
        let current = self.mirror_state(image)?;
        if current.record_present && current.enabled {
            return if current.mode == mode {
                Ok(())
            } else {
                Err(-libc::EINVAL)
            };
        }
        let peer = self.peer(image)?;
        let global_id = super::mirror_image_enable::random_mirror_uuid()?;
        let status = super::mirror_image_enable::set_mirror_image(
            &peer,
            &image.id,
            &global_id,
            mode as i32,
            super::mirror_image_enable::STATE_ENABLED,
        );
        if status != 0 { Err(status) } else { Ok(()) }
    }

    fn group_remove_image(&mut self, image: &ImageRef) -> Result<(), i32> {
        let Some(group) = self.group_of(image)? else {
            return Ok(());
        };
        let mut peer = self.peer(image)?;
        let mut input = Vec::new();
        super::group::enc_group_spec(&group.group_id, group.pool_id, &mut input)?;
        let status = peer.write_header_class(&image.id, c"image_group_remove", &input);
        if status != 0 && status != -libc::ENOENT {
            return Err(status);
        }
        Ok(())
    }

    fn remove_snapshot(&mut self, image: &ImageRef, id: u64) -> Result<(), i32> {
        if image.is_v1() {
            // K2 of a format-1 source: the one v1 snapshot-remove path (WP-5
            // S6/D2) — the header record goes first, then the pool snapshot ID
            // is released. The class call takes the snapshot NAME, so it comes
            // from the header array; an unknown ID is `-ENOENT`.
            let name = self
                .snapshots(image)?
                .into_iter()
                .find(|snapshot| snapshot.id == id)
                .map(|snapshot| snapshot.name)
                .ok_or(-libc::ENOENT)?;
            let mut peer = self.peer(image)?;
            return crate::snapshot_remove::remove_legacy_snapshot(&mut peer, image, id, &name);
        }
        let mut peer = self.peer(image)?;
        // "with unprotect": a featureless destination — every format-1
        // source's destination inherits features 0 plus MIGRATING (OPEN-3) —
        // has no LAYERING, so none of its snapshots can be protected and the
        // unprotect class call would answer `-ENOEXEC`.
        if self.image_features(image)? & rustyrbd::FEATURE_LAYERING != 0 {
            let mut unprotect = id.to_le_bytes().to_vec();
            unprotect.push(0); // PROTECTION_UNPROTECTED
            let status = peer.write_header_class(&image.id, c"set_protection_status", &unprotect);
            if status != 0 && status != -libc::ENOENT {
                return Err(status);
            }
        }
        let status = peer.write_header_class(&image.id, c"snapshot_remove", &id.to_le_bytes());
        if status != 0 && status != -libc::ENOENT {
            return Err(status);
        }
        Ok(())
    }

    fn remove_image(
        &mut self,
        image: &ImageRef,
        from_trash: bool,
        progress: &mut dyn FnMut(u64, u64) -> i32,
    ) -> Result<(), i32> {
        let mut peer = self.peer(image)?;
        if image.is_v1() {
            // K3 of a format-1 source: the WP-5 S8 direct removal (steps 4-8)
            // with the caller's trim progress. There is no trash entry, ID
            // object, directory entry, object map or journal, and `from_trash`
            // selects nothing. A header already retired is the completed
            // removal; every other error, including the V1-3 header-removal
            // error, is reported.
            return match super::remove::remove_legacy_source(&mut peer, &image.name, progress) {
                Ok(()) => Ok(()),
                Err(status) if status == -libc::ENOENT => Ok(()),
                Err(status) => Err(status),
            };
        }
        if from_trash {
            // K3: the Q2 trash move retired the name and the ID object; the
            // entry stays for K4.
            let status = super::remove::remove_from_trash(&mut peer, &image.id, progress);
            if status != 0 && status != -libc::ENOENT {
                return Err(status);
            }
            return Ok(());
        }
        // B9 (not from-trash) removes the directory entry and ID object too,
        // before the header and data retirement, so a re-run finds neither.
        let name = CString::new(image.name.clone()).map_err(|_| -libc::EINVAL)?;
        let status = peer.remove_image_directory_entry(&name, &image.id);
        if status != 0 && status != -libc::ENOENT {
            return Err(status);
        }
        let id_object = id_object_name(&image.name)?;
        let status = peer.remove_pool_object(&id_object);
        if status != 0 {
            return Err(status);
        }
        let status = super::remove::remove_image_administrative(&mut peer, &image.id, progress);
        // A header already retired is the completed removal (idempotent re-run).
        if status != 0 && status != -libc::ENOENT {
            return Err(status);
        }
        Ok(())
    }
}

impl RadosContextPair {
    /// B10 helper: compare-and-set the MIGRATION trash entry state.
    fn trash_state_set(&mut self, id: &[u8], state: u8) -> Result<(), i32> {
        // The class call is a compare-and-set: pass the observed state so a
        // re-run (already RESTORING) and a fresh NORMAL entry both work.
        let current = match super::trash_write::trash_get(self, id) {
            Ok(record) => record.state,
            Err(status) if status == -libc::ENOENT => return Err(-libc::ENOENT),
            Err(status) => return Err(status),
        };
        let status = super::trash_write::trash_state_set(self, id, state, current);
        if status != 0 { Err(status) } else { Ok(()) }
    }

    /// B10 helper: add the directory name/ID pair; an entry for the same ID is
    /// the resumable step.
    fn directory_add(&mut self, name: &[u8], id: &[u8]) -> Result<(), i32> {
        let name_c = CString::new(name).map_err(|_| -libc::EINVAL)?;
        let mut input = Vec::new();
        super::wire::enc(name, &mut input)?;
        super::wire::enc(id, &mut input)?;
        let status = self.class_write_object(c"rbd_directory", c"dir_add_image", &input);
        let status = super::trash_write::restore_directory_result(status, id, || {
            self.image_directory_id(&name_c)
        });
        if status != 0 { Err(status) } else { Ok(()) }
    }

    /// B10 helper: create the `rbd_id.<name>` object; an existing object with
    /// this ID is the resumable step, another ID is `-EEXIST`.
    fn create_id_object(&mut self, image: &ImageRef) -> Result<(), i32> {
        let object = id_object_name(&image.name)?;
        match super::trash_write::id_object_value(self, &object)? {
            Some(existing) if existing == image.id => Ok(()),
            Some(_) => Err(-libc::EEXIST),
            None => {
                let mut input = Vec::new();
                super::wire::enc(&image.id, &mut input)?;
                let status = self.exclusive_class_write_object(&object, c"set_id", &input);
                if status != 0 { Err(status) } else { Ok(()) }
            }
        }
    }
}

impl MigrationAbortStore for RadosContextPair {
    fn source_relink(&mut self, image: &ImageRef) -> Result<(), i32> {
        if image.is_v1() {
            // B10 for a format-1 source: one TMAP `'s' name <empty>`; SET is
            // idempotent, so an already listed name is the completed stage.
            // There is no trash entry, ID object or directory entry, and no
            // mirror restore (V1-4).
            let mut peer = self.peer(image)?;
            return crate::rados_context::legacy_directory::add_name(&mut peer, &image.name);
        }
        // The class call is a compare-and-set: pass the observed state so a
        // re-run (already RESTORING) and a fresh NORMAL entry both work.
        let current = match super::trash_write::trash_get(self, &image.id) {
            Ok(record) => record.state,
            Err(status) if status == -libc::ENOENT => return Err(-libc::ENOENT),
            Err(status) => return Err(status),
        };
        let status =
            super::trash_write::trash_state_set(self, &image.id, TRASH_STATE_RESTORING, current);
        if status != 0 {
            return Err(status);
        }
        if let Err(status) = self.create_id_object(image) {
            // The name belongs to another ID: reset the entry before failing so
            // a later run sees the same NORMAL state stock leaves.
            if status == -libc::EEXIST
                && let Err(rollback) = self.trash_state_set(&image.id, TRASH_STATE_NORMAL)
            {
                diag!("WARNING migration abort: trash state rollback failed ({rollback})");
            }
            return Err(status);
        }
        self.directory_add(&image.name, &image.id)
    }

    /// B11: add the image to `group` (image side and group header).
    fn group_add_image(&mut self, group: &GroupRef, image: &ImageRef) -> Result<(), i32> {
        let mut group_ctx = self
            .for_pool_namespace(group.pool_id, &image.namespace)
            .map_err(context_errno)?;
        let mut image_ctx = self.peer(image)?;
        let status = super::group::attach_group_image(
            &mut group_ctx,
            &mut image_ctx,
            &group.group_id,
            &image.id,
            group.pool_id,
            image.pool_id,
        );
        if status != 0 { Err(status) } else { Ok(()) }
    }

    fn relink_child(
        &mut self,
        child: &ChildRef,
        from: &ImageRef,
        from_snapshot: u64,
        to: &ImageRef,
        to_snapshot: u64,
    ) -> Result<(), i32> {
        let child_image = ImageRef {
            format: ImageFormat::V2,
            pool_id: child.pool_id,
            namespace: child.namespace.clone(),
            name: Vec::new(),
            id: child.image_id.clone(),
        };
        let mut child_ctx = self.peer(&child_image)?;
        let observed = child_ctx
            .observe_read_only_head_by_id_allocated(child.image_id.clone())
            .map_err(head_errno)?;
        // The parent spec is image-wide: a HEAD detach clears only the HEAD
        // overlap, so the reference survives while any child snapshot keeps an
        // overlap (spec "Relink back").
        let head_overlap = observed.head.parent_overlap();
        let mut snapshot_overlaps = Vec::new();
        for snapshot in observed.head.snap_context().ids.clone() {
            let snapshot = child_ctx
                .observe_snapshot_allocated(&observed.head, &child.image_id, snapshot)
                .map_err(snapshot_errno)?;
            snapshot_overlaps.push(snapshot.parent_overlap());
        }
        let parent = observed.head.parent().cloned();
        let effective = rustyrbd::migration_children::effective_parent(
            parent.as_ref(),
            head_overlap,
            snapshot_overlaps,
        );
        // The per-child decision is shared with the in-memory store: the
        // parent names the source snapshot (rewrite), the target (repair of an
        // interrupted relink) or is absent; anything else is `-ESTALE`.
        let decision = rustyrbd::migration_children::relink_parent(
            effective,
            from,
            from_snapshot,
            to,
            to_snapshot,
        )?;
        // The registration format is a property of the existing child (its
        // CLONE_CHILD operation feature), not of the default for new clones:
        // that default is "auto" and resolves to format 1 on a cluster whose
        // minimum client release predates Mimic, which moved a v2 child's
        // registration into `rbd_children` and left the v2 one behind.
        let clone_v2 = registers_on_parent_header(observed.head.op_features());
        // Detach the registration from the destination snapshot first; a
        // missing registration is the resumable step.
        let mut chain = Vec::new();
        let detach_ctx = if clone_v2 {
            self.peer(from)?
        } else {
            self.peer(&child_image)?
        };
        crate::snapshot_remove::Upstream {
            parent: rustyrbd::ParentSpec {
                pool: from.pool_id,
                namespace: from.namespace.clone(),
                image_id: from.id.clone(),
                snapshot_id: from_snapshot,
            },
            contexts: detach_ctx,
            clone_v2,
            child: rustyrbd::ChildImageSpec {
                pool: child.pool_id,
                namespace: child.namespace.clone(),
                image_id: child.image_id.clone(),
            },
        }
        .detach(&mut chain)?;
        // Rewrite the parent reference unless it already names the target; a
        // child without any overlap only moves its registration.
        if decision == rustyrbd::migration_children::RelinkParent::Rewrite {
            // The child already names `from` as parent: replacing that
            // reference needs `reattach`, else `parent_attach` answers -EEXIST
            // for a differing spec (cls_rbd contract, parent_attach order).
            let status = crate::clone_copy_api::attach_parent_spec(
                &mut child_ctx,
                &child.image_id,
                &rustyrbd::ParentSpec {
                    pool: to.pool_id,
                    namespace: to.namespace.clone(),
                    image_id: to.id.clone(),
                    snapshot_id: to_snapshot,
                },
                rustyrbd::migration_children::retained_overlap(head_overlap),
                true,
            );
            if status != 0 {
                return Err(status);
            }
            // Stock notifies the changed child header.
            let notify = child_ctx.notify_image_update(&child.image_id);
            if notify != 0 {
                return Err(notify);
            }
        }
        let mut to_ctx = self.peer(to)?;
        let status = if clone_v2 {
            crate::clone_copy_api::attach_child_v2(
                &mut child_ctx,
                &child.image_id,
                &mut to_ctx,
                &to.id,
                to_snapshot,
                child.pool_id,
                &child.namespace,
            )
        } else {
            let status = crate::clone_copy_api::attach_child_v1(
                &mut child_ctx,
                to.pool_id,
                &to.id,
                to_snapshot,
                &child.image_id,
            );
            if status != 0 {
                status
            } else {
                to_ctx.notify_image_update(&to.id)
            }
        };
        if status != 0 { Err(status) } else { Ok(()) }
    }

    fn revert_data(
        &mut self,
        source: &ImageRef,
        destination: &ImageRef,
        boundary: Option<u64>,
        progress: &mut dyn FnMut(u64, u64),
    ) -> Result<(), i32> {
        super::migration_revert::revert_data(self, source, destination, boundary, progress)
    }
}

impl MigrationCommitStore for RadosContextPair {
    fn trash_remove(&mut self, image: &ImageRef) -> Result<(), i32> {
        let mut peer = self.peer(image)?;
        let header_present = match peer.metadata_object_exists(&head_object_name(&image.id)?) {
            0 => true,
            status if status == -libc::ENOENT => false,
            status => return Err(status),
        };
        if !header_present {
            // D7: K3 removed the header object; its by-ID objects survive it.
            let status = super::remove::remove_auxiliary_objects(&mut peer, &image.id, true);
            if status != 0 {
                return Err(status);
            }
        }
        super::trash_write::trash_entry_remove(&mut peer, &image.id)
    }
}

fn to_spec(record: &MigrationRecord) -> MigrationSpec {
    MigrationSpec {
        header_type: record.header_type,
        pool_id: record.pool_id,
        pool_namespace: record.pool_namespace.clone(),
        image_name: record.image_name.clone(),
        image_id: record.image_id.clone(),
        snap_seqs: record
            .snap_seqs
            .iter()
            .map(|(source, destination)| (*source, *destination))
            .collect(),
        overlap: record.overlap,
        flatten: record.flatten,
        mirroring: record.mirroring,
        state: record.state,
        state_description: record.state_description.clone(),
        mirror_image_mode: record.mirror_image_mode,
        source_spec: record.source_spec.clone(),
    }
}

impl MigrationStore for RadosContextPair {
    fn write_record(&mut self, image: &ImageRef, record: &MigrationRecord) -> Result<(), i32> {
        let mut peer = self.peer(image)?;
        let status = crate::migration_api::write_migration_spec(&mut peer, image, &to_spec(record));
        if status != 0 {
            return Err(status);
        }
        // Stock notifies the header after `migration_set` (Q3/Q6): the object
        // the record lives on, `<name>.rbd` for a format-1 source.
        let header = header_object(image)?;
        let notify = peer.notify_image_object(&header);
        if notify != 0 { Err(notify) } else { Ok(()) }
    }

    fn mirror_disable(&mut self, image: &ImageRef) -> Result<(), i32> {
        let peer = self.peer(image)?;
        let status = super::mirror_image_enable::disable_for_removal(&peer, &image.id, false, true);
        if status != 0 { Err(status) } else { Ok(()) }
    }

    fn source_unlink(&mut self, image: &ImageRef) -> Result<(), i32> {
        if image.is_v1() {
            // Q2 for a format-1 source: one TMAP `'r' name` on `rbd_directory`
            // in the source pool/namespace. There is no trash entry, ID object
            // or directory omap entry, and an absent key is the completed
            // unlink (V1-2/D1).
            let mut peer = self.peer(image)?;
            return remove_name(&mut peer, &image.name);
        }
        // Q2: the move owns its by-ID ownership preparation and request block;
        // a group member is allowed for a migration source.
        let name = CString::new(image.name.clone()).map_err(|_| -libc::EINVAL)?;
        let mut peer = self.peer(image)?;
        let id = super::trash_write::trash_move_pair(
            &mut peer,
            &name,
            0,
            rustyrbd::migration_terminal::TRASH_SOURCE_MIGRATION,
            Some(&image.id),
            true,
        )?;
        if id != image.id {
            return Err(-libc::ESTALE);
        }
        Ok(())
    }

    fn create_destination(
        &mut self,
        destination: &ImageRef,
        image: &DestinationImage,
        parent: Option<&rustyrbd::ParentSpec>,
        parent_overlap: u64,
    ) -> Result<(), i32> {
        let mut peer = self.peer(destination)?;
        let name = CString::new(destination.name.clone()).map_err(|_| -libc::EINVAL)?;
        let id = std::str::from_utf8(&destination.id).map_err(|_| -libc::EINVAL)?;
        let geometry = crate::rados_context::CreateGeometry {
            size: image.size,
            features: image.features,
            order: image.order,
            stripe_unit: image.stripe_unit,
            stripe_count: image.stripe_count,
            journal: None,
            // A migration destination takes its mirror mode from the spec.
            mirror_mode: None,
            mirror_skip: false,
        };
        let data_pool = image
            .data_pool
            .as_ref()
            .map(|pool| CString::new(pool.clone()).map_err(|_| -libc::EINVAL))
            .transpose()?;
        // Mirror auto-enable stays skipped: the captured mode travels in the
        // destination record (Q6).
        let status = peer.create_image_destination_with_id(
            &name,
            &geometry,
            data_pool.as_deref(),
            false,
            Some(id),
        );
        if status != 0 {
            return Err(status);
        }
        if let Some(parent) = parent {
            crate::clone_copy_api::register_clone(
                &mut peer,
                &name,
                &destination.id,
                parent,
                parent_overlap,
            )?;
        }
        Ok(())
    }

    fn copy_snapshot_structure(
        &mut self,
        source: &ImageRef,
        destination: &ImageRef,
        flatten: bool,
    ) -> Result<BTreeMap<u64, u64>, i32> {
        // The same Q0 rule again: a revision created between Q0 and Q5 must
        // not be copied into a mixed-parent destination.
        rustyrbd::migration_store::validate_revision_parents(self, source, flatten)?;
        let mut source_ctx = self.peer(source)?;
        // Per revision: (source snapshot id, name, stored size, parent
        // overlap). A format-1 source has no parent field and reads its
        // snapshot array from `<name>.rbd`; each revision keeps its own size.
        let (head_size, head_parent, head_overlap, revisions) = if source.is_v1() {
            // The one v1 snapshot mapping: HEAD size from the header, the
            // revisions from `snapshots()` (ascending ID, per-snapshot size,
            // no parent).
            let header = legacy_header(&source_ctx, source)?;
            let revisions: Vec<(u64, Vec<u8>, u64, Option<u64>)> = self
                .snapshots(source)?
                .into_iter()
                .map(|snapshot| (snapshot.id, snapshot.name, snapshot.size, None))
                .collect();
            (header.image_size, None, 0, revisions)
        } else {
            let observed = source_ctx
                .observe_read_only_head_by_id_allocated(source.id.clone())
                .map_err(head_errno)?;
            let head_size = observed.head.header().size;
            let head_parent = observed.head.parent().cloned();
            let head_overlap = observed.head.parent_overlap().unwrap_or(0);
            let mut ids = observed.head.snap_context().ids.clone();
            ids.sort_unstable();
            let mut revisions = Vec::with_capacity(ids.len());
            for id in ids {
                let snapshot = source_ctx
                    .observe_snapshot_allocated(&observed.head, &source.id, id)
                    .map_err(snapshot_errno)?;
                revisions.push((
                    id,
                    snapshot.info().name.clone(),
                    snapshot.info().image_size,
                    snapshot.parent_overlap(),
                ));
            }
            (head_size, head_parent, head_overlap, revisions)
        };
        let write_contexts = self
            .peer(destination)?
            .duplicate_metadata_pair()
            .map_err(context_errno)?;
        let mut writer = crate::FlatImageWriter::open_by_id(write_contexts, &destination.id)
            .map_err(crate::flat_writer::OpenRefusal::errno)?;
        let mut snap_seqs = BTreeMap::new();
        let result = (|| -> Result<(), i32> {
            for (source_id, name, size, overlap) in &revisions {
                // Size first, then the revision's own parent overlap, then the
                // snapshot that captures both (spec "Parent and overlap
                // mapping"). A parented source has an overlap for every
                // revision (validate_revision_parents).
                writer.stage_migration_resize(*size)?;
                if !flatten && let Some(parent) = &head_parent {
                    writer.stage_parent_overlap(parent, overlap.unwrap_or(0))?;
                }
                let destination_id = writer.stage_migration_snapshot(name)?;
                snap_seqs.insert(*source_id, destination_id);
            }
            // HEAD returns to the source HEAD size and overlap (zero is a
            // valid overlap).
            writer.stage_migration_resize(head_size)?;
            if !flatten && let Some(parent) = &head_parent {
                writer.stage_parent_overlap(parent, head_overlap)?;
            }
            Ok(())
        })();
        let close = writer.close();
        result?;
        if close != 0 {
            return Err(close);
        }
        Ok(snap_seqs)
    }

    fn copy_metadata(&mut self, source: &ImageRef, destination: &ImageRef) -> Result<(), i32> {
        let mut source_ctx = self.peer(source)?;
        let mut destination_ctx = self.peer(destination)?;
        // The v1 source keeps its metadata on `<name>.rbd`; the destination is
        // always format 2 (`rbd_header.<id>`).
        let source_object = header_object(source)?;
        let destination_object = header_object(destination)?;
        let status = crate::clone_copy_api::copy_metadata_object(
            &mut source_ctx,
            &source_object,
            &mut destination_ctx,
            &destination_object,
        );
        if status != 0 { Err(status) } else { Ok(()) }
    }

    fn notify(&mut self, image: &ImageRef) -> Result<(), i32> {
        let peer = self.peer(image)?;
        let status = peer.notify_image_update(&image.id);
        if status != 0 { Err(status) } else { Ok(()) }
    }
}

#[cfg(test)]
mod registration_format_tests {
    use super::registers_on_parent_header;

    #[test]
    fn a_child_with_the_clone_child_feature_is_registered_on_the_parent_header() {
        assert!(registers_on_parent_header(Some(
            crate::clone_copy_api::CLONE_CHILD_OP_FEATURE
        )));
        assert!(registers_on_parent_header(Some(
            crate::clone_copy_api::CLONE_CHILD_OP_FEATURE | 1
        )));
    }

    #[test]
    fn a_child_without_the_feature_is_registered_in_rbd_children() {
        assert!(!registers_on_parent_header(None));
        assert!(!registers_on_parent_header(Some(0)));
        assert!(!registers_on_parent_header(Some(1)));
    }
}
