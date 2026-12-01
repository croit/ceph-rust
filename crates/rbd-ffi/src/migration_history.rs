// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Owned migration DATA history transfer and authoritative map publication.

use super::*;
use crate::rados_context::{MetadataWriteCondition, WritePermitError};
use rustyrados::diag;
use rustyrbd::{ImageSnapContext, ObjectMapRebuild};

use opwire::{NOSNAP, SNAPDIR};

struct Revision {
    source: u64,
    layout: ImageLayout,
    context: ImageSnapContext,
}

struct RevisionMap {
    destination: u64,
    plan: ObjectMapRebuild,
    map: LoadedObjectMap,
}

struct RuntimeHistory {
    ids: Vec<u64>,
    head_boundary: u64,
    head_revision_size: u64,
    overlap: u64,
}

/// An independent DATA lane retains real watched ownership while the caller
/// releases its writer mutex. The caller keeps its serial activity ticket
/// and the writer alive through copy and publication.
pub(crate) struct MigrationHistoryCopy {
    contexts: RadosContextPair,
    lane: WriteLane,
    permit: WritePermit,
    generation: u64,
    layout: ImageLayout,
    revisions: Vec<Revision>,
    maps: Vec<RevisionMap>,
    copy_extent: u64,
    complete: bool,
    validation: ObjectMapRebuild,
}

pub(crate) struct ImportedRange<'a> {
    pub(crate) snapshots: &'a [(u64, u64, u64)],
    pub(crate) head_size: u64,
    pub(crate) destination: (u64, &'a [(u64, u64)]),
    pub(crate) offset: u64,
    pub(crate) length: u64,
}

fn check(permit: &WritePermit, generation: u64) -> Result<(), c_int> {
    permit
        .check_generation(generation)
        .map_err(|error| match error {
            WritePermitError::Status(status) => status,
            WritePermitError::OwnershipRestart => -libc::EAGAIN,
        })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MigrationHistoryError {
    Status(c_int),
    Restart,
}

impl MigrationHistoryError {
    pub(crate) fn status(self) -> c_int {
        match self {
            Self::Status(status) => status,
            Self::Restart => -libc::EAGAIN,
        }
    }
}

impl From<c_int> for MigrationHistoryError {
    fn from(status: c_int) -> Self {
        Self::Status(status)
    }
}

fn check_copy(permit: &WritePermit, generation: u64) -> Result<(), MigrationHistoryError> {
    match permit.check_generation(generation) {
        Ok(()) => Ok(()),
        Err(WritePermitError::OwnershipRestart) => Err(MigrationHistoryError::Restart),
        Err(WritePermitError::Status(status))
            if status == -libc::EAGAIN && permit.generation_changed(generation) =>
        {
            Err(MigrationHistoryError::Restart)
        }
        Err(WritePermitError::Status(status)) => Err(MigrationHistoryError::Status(status)),
    }
}

fn revision_contexts(snapshots: &[(u64, u64, u64)]) -> Result<Vec<ImageSnapContext>, c_int> {
    let mut contexts = Vec::new();
    let mut ids = Vec::new();
    contexts
        .try_reserve_exact(snapshots.len().checked_add(1).ok_or(-libc::EOVERFLOW)?)
        .map_err(|_| -libc::ENOMEM)?;
    ids.try_reserve_exact(snapshots.len())
        .map_err(|_| -libc::ENOMEM)?;
    let mut previous = (0, 0);
    for &(source, destination, _) in snapshots {
        if source <= previous.0
            || destination <= previous.1
            || source >= NOSNAP
            || destination >= NOSNAP
        {
            return Err(-libc::EINVAL);
        }
        contexts.push(ImageSnapContext {
            sequence: ids.first().copied().unwrap_or(0),
            ids: ids.clone(),
        });
        ids.insert(0, destination);
        previous = (source, destination);
    }
    contexts.push(ImageSnapContext {
        sequence: ids.first().copied().unwrap_or(0),
        ids,
    });
    Ok(contexts)
}

/// Reconcile immutable persisted source rows with current destination
/// geometry. Locally created snapshots expand only the runtime HEAD boundary;
/// they never become extra source keys or modify the persisted overlap.
fn runtime_history(
    snapshots: &[(u64, u64, u64)],
    source_head_size: u64,
    destination: (u64, &[(u64, u64)]),
) -> Result<RuntimeHistory, c_int> {
    revision_contexts(snapshots)?;
    let (head_size, actual) = destination;
    if actual.iter().any(|(id, _)| *id == 0 || *id >= NOSNAP)
        || actual.windows(2).any(|pair| pair[0].0 >= pair[1].0)
    {
        return Err(-libc::EINVAL);
    }
    for &(_, id, size) in snapshots {
        let index = actual
            .binary_search_by_key(&id, |entry| entry.0)
            .map_err(|_| -libc::ESTALE)?;
        if actual[index].1 != size {
            return Err(-libc::ESTALE);
        }
    }
    let last_imported = snapshots.last().map_or(0, |entry| entry.1);
    for &(id, _) in actual.iter().take_while(|(id, _)| *id <= last_imported) {
        if !snapshots.iter().any(|entry| entry.1 == id) {
            return Err(-libc::ESTALE);
        }
    }
    let local = actual.iter().find(|(id, _)| *id > last_imported);
    let head_boundary = local.map_or(NOSNAP, |entry| entry.0);
    let head_revision_size = local.map_or(head_size, |entry| entry.1);
    let overlap = snapshots.iter().map(|entry| entry.2).fold(
        local.map_or(head_size.min(source_head_size), |entry| entry.1),
        u64::max,
    );
    Ok(RuntimeHistory {
        ids: actual.iter().map(|entry| entry.0).collect(),
        head_boundary,
        head_revision_size,
        overlap,
    })
}

/// Empty snapsets have no durable imported history, even if a zero sequence
/// equals the final context. Clone-only snapsets retain their sequence fence.
fn history_complete(history: &opwire::ObjListSnapResponse, final_sequence: u64) -> bool {
    !history.clones.is_empty() && history.seq >= final_sequence
}

/// Assemble a physical destination object from logical source intervals.
fn materialize_object(
    layout: &ImageLayout,
    number: u64,
    buffer: &mut Vec<u8>,
    mut read: impl FnMut(u64, &mut [u8]) -> Result<(), c_int>,
) -> Result<u64, c_int> {
    let end = layout.object_prefix_end(number, layout.image_size());
    let length = usize::try_from(end).map_err(|_| -libc::EOVERFLOW)?;
    if length > buffer.len() {
        buffer
            .try_reserve_exact(length - buffer.len())
            .map_err(|_| -libc::ENOMEM)?;
    }
    buffer.resize(length, 0);
    let mut offset = 0u64;
    while offset < end {
        let (logical, span) = layout
            .object_span(number, offset, end - offset)
            .ok_or(-libc::EIO)?;
        read(
            logical,
            &mut buffer[offset as usize..(offset + span) as usize],
        )?;
        offset += span;
    }
    Ok(end)
}

impl FlatImageWriter {
    /// Effective mapped history overlap for resize preparation. Includes
    /// imported snapshot sizes and the earliest post-import local boundary;
    /// it is independent of later local snapshots and never rewrites the
    /// persisted source overlap. The caller intersects its affected trim range
    /// with this bound while retaining normal writer serialization.
    pub(crate) fn migration_effective_overlap(
        snapshots: &[(u64, u64, u64)],
        source_head_size: u64,
        destination: (u64, &[(u64, u64)]),
    ) -> Result<u64, c_int> {
        Ok(runtime_history(snapshots, source_head_size, destination)?.overlap)
    }

    /// Pin the persisted source→destination history under normal ownership.
    /// Every supplied snapshot ID and size must match the watched header.
    /// Invalid flags become durable BEFORE any historical content changes.
    pub(crate) fn prepare_migration_history(
        &mut self,
        snapshots: &[(u64, u64, u64)],
        head_size: u64,
        destination: (u64, &[(u64, u64)]),
    ) -> Result<MigrationHistoryCopy, c_int> {
        if self.purpose != WritePurpose::MigrationDestination
            && !(self.purpose == WritePurpose::NativeImport
                && self.migration_state
                    == Some(crate::image_api::migration::MIGRATION_STATE_EXECUTING))
        {
            return Err(-libc::EINVAL);
        }
        self.prepare_migration_history_inner(snapshots, head_size, destination, true, None)
    }

    fn prepare_migration_history_inner(
        &mut self,
        snapshots: &[(u64, u64, u64)],
        source_head_size: u64,
        destination: (u64, &[(u64, u64)]),
        build_maps: bool,
        retained_resize: Option<&crate::flat_writer::ResizePlan>,
    ) -> Result<MigrationHistoryCopy, c_int> {
        if let Some(plan) = retained_resize {
            self.validate_resize(plan)?;
        }
        let contexts = revision_contexts(snapshots)?;
        let runtime = runtime_history(snapshots, source_head_size, destination)?;
        self.refresh().inspect_err(|&status| {
            diag!("migration history stage=refresh status={status}");
        })?;
        if let Some(plan) = retained_resize {
            self.validate_resize(plan)?;
        }
        if self.layout.image_size() != destination.0
            || !self
                .observed
                .observed
                .head
                .snap_context()
                .ids
                .iter()
                .rev()
                .copied()
                .eq(runtime.ids.iter().copied())
        {
            return Err(-libc::ESTALE);
        }
        let reply = self
            .contexts
            .read_header_class(&self.observed.observed.image_id, c"migration_get", &[])
            .map_err(read_errno)?;
        let spec = crate::image_api::migration::dec_migration_spec(&reply)?;
        let mapped: Vec<_> = snapshots.iter().map(|entry| (entry.0, entry.1)).collect();
        if mapped != spec.snap_seqs || source_head_size != spec.overlap {
            return Err(-libc::ESTALE);
        }
        for &(id, size) in destination.1 {
            let snapshot = self
                .contexts
                .observe_snapshot_allocated(
                    &self.observed.observed.head,
                    &self.observed.observed.image_id,
                    id,
                )
                .map_err(snapshot_errno)?;
            if snapshot.info().image_size != size {
                return Err(-libc::ESTALE);
            }
        }
        if let Some(plan) = retained_resize {
            self.validate_resize(plan)?;
        } else {
            self.ensure_owner().inspect_err(|&status| {
                diag!("migration history stage=owner status={status}");
            })?;
        }
        if self.capabilities.object_map {
            let invalid = 1u64 | if self.capabilities.fast_diff { 2 } else { 0 };
            for id in runtime.ids.iter().copied().chain(std::iter::once(NOSNAP)) {
                if let Some(plan) = retained_resize {
                    self.validate_resize(plan)?;
                }
                let mut flags = invalid.to_le_bytes().to_vec();
                flags.extend_from_slice(&invalid.to_le_bytes());
                flags.extend_from_slice(&id.to_le_bytes());
                let status = self.mutate_header(c"set_flags", &flags);
                if status != 0 {
                    return Err(status);
                }
            }
            self.refresh_observed()?;
            if let Some(plan) = retained_resize {
                self.validate_resize(plan)?;
            }
        }
        let generation = self.observed.generation();
        let permit = self
            .watch
            .admit_write(generation)
            .map_err(watched_errno)
            .inspect_err(|&status| {
                diag!("migration history stage=admit_write status={status}");
            })?;
        if let Some(plan) = retained_resize {
            self.validate_resize(plan)?;
        }
        let pair = self
            .contexts
            .duplicate_write_pair()
            .map_err(context_errno)?;
        pair.select_data_snapshot(SNAPDIR);
        let lane = pair.new_write_lane(&self.watch).map_err(context_errno)?;
        let mut revisions = Vec::new();
        revisions
            .try_reserve_exact(contexts.len())
            .map_err(|_| -libc::ENOMEM)?;
        for ((source, size), context) in snapshots
            .iter()
            .map(|entry| (entry.0, entry.2))
            .chain(std::iter::once((NOSNAP, runtime.head_revision_size)))
            .zip(contexts)
        {
            revisions.push(Revision {
                source,
                layout: (*self.layout).clone().with_image_size(size),
                context,
            });
        }
        let mut maps = Vec::new();
        if build_maps && self.capabilities.object_map {
            maps.try_reserve_exact(destination.1.len().checked_add(1).ok_or(-libc::EOVERFLOW)?)
                .map_err(|_| -libc::ENOMEM)?;
            for (id, size) in destination
                .1
                .iter()
                .copied()
                .chain(std::iter::once((NOSNAP, destination.0)))
            {
                let layout = (*self.layout).clone().with_image_size(size);
                maps.push(RevisionMap {
                    destination: id,
                    plan: ObjectMapRebuild::new(&runtime.ids, id, self.capabilities.fast_diff)
                        .map_err(map_decode_errno)?,
                    map: LoadedObjectMap::filled(layout.object_count(), ObjectState::Nonexistent)
                        .map_err(map_decode_errno)?,
                });
            }
        }
        let maximum_size = destination
            .1
            .iter()
            .map(|entry| entry.1)
            .fold(destination.0, u64::max);
        Ok(MigrationHistoryCopy {
            contexts: pair,
            lane,
            permit,
            generation,
            layout: (*self.layout).clone().with_image_size(maximum_size),
            revisions,
            maps,
            // Enumerate every mapped historical allocation, including older
            // snapshots larger than HEAD. A small HEAD must not erase history.
            copy_extent: runtime.overlap,
            complete: false,
            validation: ObjectMapRebuild::new(&runtime.ids, runtime.head_boundary, false)
                .map_err(map_decode_errno)?,
        })
    }

    /// Materialize every historical revision before an application mutation
    /// can advance the object's snapset. The caller holds its ordinary DATA
    /// serial ticket and writer mutex through this method AND the mutation.
    /// `read(NOSNAP, ..)` binds true source HEAD for mutation copyup, including
    /// PREPARED writes. Ordinary missing-object reads retain Selected backing.
    /// Snapshot keys are always explicit.
    /// Snapshot and HEAD maps remain invalid until the full executor rebuild.
    pub(crate) fn ensure_imported_range(
        &mut self,
        snapshots: &[(u64, u64, u64)],
        head_size: u64,
        destination: (u64, &[(u64, u64)]),
        offset: u64,
        length: u64,
        read: impl FnMut(u64, u64, &mut [u8]) -> Result<(), c_int>,
    ) -> Result<(), c_int> {
        self.ensure_imported_range_inner(
            ImportedRange {
                snapshots,
                head_size,
                destination,
                offset,
                length,
            },
            None,
            read,
        )
    }

    /// Reconcile source history while borrowing the caller's already admitted
    /// resize authority. This path never reacquires image ownership; the
    /// retained resize plan is checked around header stages and every copy.
    pub(crate) fn ensure_imported_range_retained(
        &mut self,
        range: ImportedRange<'_>,
        plan: &crate::flat_writer::ResizePlan,
        read: impl FnMut(u64, u64, &mut [u8]) -> Result<(), c_int>,
    ) -> Result<(), c_int> {
        self.ensure_imported_range_inner(range, Some(plan), read)
    }

    fn ensure_imported_range_inner(
        &mut self,
        range: ImportedRange<'_>,
        retained_resize: Option<&crate::flat_writer::ResizePlan>,
        mut read: impl FnMut(u64, u64, &mut [u8]) -> Result<(), c_int>,
    ) -> Result<(), c_int> {
        let ImportedRange {
            snapshots,
            head_size,
            destination,
            offset,
            length,
        } = range;
        if length == 0 {
            return Ok(());
        }
        if let Some(plan) = retained_resize {
            self.validate_resize(plan)?;
        }
        // Public migration-backing admission is separate from the execute-only
        // purpose. Neither an ordinary Image writer nor unrelated migration
        // headers can invoke this privileged historical DATA operation.
        if self.purpose.metadata_features() & (1 << 9) == 0 {
            return Err(-libc::EINVAL);
        }
        self.refresh()?;
        let reply = self
            .contexts
            .read_header_class(&self.observed.observed.image_id, c"migration_get", &[])
            .map_err(read_errno)?;
        let spec = crate::image_api::migration::dec_migration_spec(&reply)?;
        use crate::image_api::migration::{
            MIGRATION_HEADER_TYPE_DST, MIGRATION_STATE_EXECUTED, MIGRATION_STATE_EXECUTING,
            MIGRATION_STATE_PREPARED,
        };
        if spec.header_type == MIGRATION_HEADER_TYPE_DST && spec.state == MIGRATION_STATE_EXECUTED {
            crate::migration_api::validate_migration_backing(&spec)?;
            self.lane.set_migration_snapc_guard(None)?;
            return Ok(());
        }
        if spec.header_type != MIGRATION_HEADER_TYPE_DST
            || !matches!(
                spec.state,
                MIGRATION_STATE_PREPARED | MIGRATION_STATE_EXECUTING
            )
        {
            return Err(-libc::EROFS);
        }
        if let Some(plan) = retained_resize {
            self.validate_resize(plan)?;
        }
        crate::migration_api::validate_migration_backing(&spec)?;
        let mapped: Vec<_> = snapshots
            .iter()
            .map(|&(source, destination, _)| (source, destination))
            .collect();
        if mapped != spec.snap_seqs || head_size != spec.overlap {
            return Err(-libc::ESTALE);
        }
        let final_boundary = mapped
            .iter()
            .map(|(_, destination)| *destination)
            .rfind(|destination| *destination < NOSNAP)
            .unwrap_or(0);
        self.lane.set_migration_snapc_guard(None)?;
        if let Some(plan) = retained_resize {
            self.validate_resize(plan)?;
        }
        if offset >= destination.0 {
            return Err(-libc::EINVAL);
        }
        let accepted = length.min(destination.0 - offset);
        let mut copy = self.prepare_migration_history_inner(
            snapshots,
            head_size,
            destination,
            false,
            retained_resize,
        )?;
        let mut objects = HashSet::new();
        let mut cursor = 0;
        let mut buffer = Vec::new();
        while cursor < accepted {
            let extent = copy
                .layout
                .first_extent(offset + cursor, accepted - cursor)
                .ok_or(-libc::EIO)?;
            if objects.insert(extent.object_number) {
                if let Some(plan) = retained_resize {
                    self.validate_resize(plan)?;
                }
                copy.copy_object(
                    extent.object_number,
                    true,
                    &mut buffer,
                    self.cryptor_encryption(),
                    &mut read,
                )
                .map_err(MigrationHistoryError::status)?;
                if let Some(plan) = retained_resize {
                    self.validate_resize(plan)?;
                }
            }
            cursor += extent.length;
        }
        check(&copy.permit, copy.generation)?;
        if let Some(plan) = retained_resize {
            self.validate_resize(plan)?;
        }
        self.lane.set_migration_snapc_guard(Some(final_boundary))
    }

    /// Save all physically reconstructed maps before clearing any invalid flag.
    /// The retained permit and serial ticket exclude ownership/metadata changes.
    pub(crate) fn commit_migration_history(
        &mut self,
        copy: MigrationHistoryCopy,
    ) -> Result<CommittedUpdate, c_int> {
        if !copy.complete {
            return Err(-libc::EINVAL);
        }
        check(&copy.permit, copy.generation)?;
        self.watch
            .validate_generation(copy.generation)
            .map_err(watched_errno)?;
        for revision in &copy.maps {
            let encoded = revision.map.encode().map_err(map_decode_errno)?;
            check(&copy.permit, copy.generation)?;
            let status = if revision.destination == NOSNAP {
                let owner = self.ownership.mapped.as_mut().ok_or(-libc::EINVAL)?;
                owner.leases.map_access.restore_snapshot_map(
                    &self.watch,
                    &mut owner.leases.header_lease,
                    &encoded,
                )
            } else {
                let mut name = b"rbd_object_map.".to_vec();
                name.extend_from_slice(&self.observed.observed.image_id);
                name.extend_from_slice(format!(".{:016x}", revision.destination).as_bytes());
                let name = CString::new(name).map_err(|_| -libc::EINVAL)?;
                let condition = match self.contexts.metadata_object_version(&name) {
                    Ok(version) => MetadataWriteCondition::Version(version),
                    Err(crate::rados_context::ClassReadError::Remote(status))
                        if status == -libc::ENOENT =>
                    {
                        MetadataWriteCondition::Absent
                    }
                    Err(error) => return Err(read_errno(error)),
                };
                self.contexts.write_metadata_class_conditioned(
                    &name,
                    c"rbd",
                    c"object_map_save",
                    &encoded,
                    condition,
                )
            };
            if status != 0 {
                return Err(status);
            }
        }
        for revision in &copy.maps {
            check(&copy.permit, copy.generation)?;
            let mut flags = 0u64.to_le_bytes().to_vec();
            flags.extend_from_slice(&3u64.to_le_bytes());
            flags.extend_from_slice(&revision.destination.to_le_bytes());
            let status = self.mutate_header(c"set_flags", &flags);
            if status != 0 {
                return Err(status);
            }
        }
        if let Some(owner) = &mut self.ownership.mapped {
            let map = copy.maps.into_iter().last().ok_or(-libc::EINVAL)?.map;
            owner.map = map;
            owner.leases.map_access.rebuilt();
            self.map_refresh_required = false;
        }
        drop(copy.permit);
        Ok(CommittedUpdate {
            mutation_status: 0,
            refresh_status: self.refresh_observed().map_or_else(|status| status, |()| 0),
        })
    }
}

/// Encrypt the DATA-area spans of one materialized destination object with the
/// destination format. Header-area bytes (below the data offset) stay raw, and
/// the whole span is transformed, so zero-filled extents become encrypted zero
/// units rather than holes (spec ffi-encryption "Copyup").
fn encrypt_materialized_object(
    layout: &ImageLayout,
    number: u64,
    data: &mut [u8],
    crypto: &rustyrbd::luks::Cryptor,
    data_offset: u64,
) -> Result<(), c_int> {
    let end = data.len() as u64;
    let mut offset = 0u64;
    while offset < end {
        let (logical, span) = layout
            .object_span(number, offset, end - offset)
            .ok_or(-libc::EIO)?;
        if logical >= data_offset {
            let start = offset as usize;
            let length = span as usize;
            let at = logical - data_offset;
            // AES-XTS works on 16-byte blocks; the last partial block of a
            // mid-unit image end is padded so the stored prefix is the start
            // of a complete encrypted block.
            let aligned = length / 16 * 16;
            crypto
                .crypt_blocks(&mut data[start..start + aligned], at, false)
                .map_err(|_| -libc::EIO)?;
            if aligned < length {
                let mut tail = [0u8; 16];
                tail[..length - aligned].copy_from_slice(&data[start + aligned..start + length]);
                crypto
                    .crypt_blocks(&mut tail, at + aligned as u64, false)
                    .map_err(|_| -libc::EIO)?;
                data[start + aligned..start + length].copy_from_slice(&tail[..length - aligned]);
            }
        }
        offset += span;
    }
    Ok(())
}

impl MigrationHistoryCopy {
    /// Query the object's full snapset, including clone-only objects whose
    /// HEAD is absent. A final sequence is authoritative only because each
    /// revision install is atomic and every application mutation uses copyup.
    fn copy_object(
        &mut self,
        number: u64,
        head_whiteout: bool,
        buffer: &mut Vec<u8>,
        encrypt: Option<(&rustyrbd::luks::Cryptor, u64)>,
        read: &mut impl FnMut(u64, u64, &mut [u8]) -> Result<(), c_int>,
    ) -> Result<(), MigrationHistoryError> {
        check_copy(&self.permit, self.generation)?;
        let mut name = Vec::new();
        self.layout.write_object_name(number, &mut name);
        let name = CString::new(name).map_err(|_| -libc::EIO)?;
        let history = match self.contexts.list_data_object_revisions(&name) {
            Ok(history) => history,
            Err(status) if status == -libc::ENOENT => opwire::ObjListSnapResponse::default(),
            Err(status) => return Err(MigrationHistoryError::Status(status)),
        };
        self.validation.state(&history).map_err(map_decode_errno)?;
        let final_sequence = self.revisions.last().ok_or(-libc::EINVAL)?.context.sequence;
        if history_complete(&history, final_sequence) {
            return Ok(());
        }
        let mut historical_allocation = history.clones.iter().any(|clone| clone.cloneid != NOSNAP);
        for revision in &self.revisions {
            check_copy(&self.permit, self.generation)?;
            if history.seq > revision.context.sequence {
                continue;
            }
            let materialized =
                materialize_object(&revision.layout, number, buffer, |logical, bytes| {
                    read(revision.source, logical, bytes)?;
                    check_copy(&self.permit, self.generation).map_err(MigrationHistoryError::status)
                });
            if let Err(status) = materialized {
                return Err(
                    if status == -libc::EAGAIN && self.permit.generation_changed(self.generation) {
                        MigrationHistoryError::Restart
                    } else {
                        MigrationHistoryError::Status(status)
                    },
                );
            }
            // The source plaintext decides sparseness; the installed bytes are
            // ciphertext whenever the destination has a loaded format.
            let zero = buffer.iter().all(|byte| *byte == 0);
            if let Some((crypto, data_offset)) = encrypt
                && let Err(status) = encrypt_materialized_object(
                    &revision.layout,
                    number,
                    buffer,
                    crypto,
                    data_offset,
                )
            {
                return Err(MigrationHistoryError::Status(status));
            }
            if revision.source != NOSNAP && !zero {
                historical_allocation = true;
            }
            // Removing an already-DNE HEAD is an ENOENT no-op and does not
            // establish the final snapshot-sequence fence. Retain a real
            // empty HEAD when old clones/data need that fence, so incomplete
            // source fallback cannot resurrect an older nonzero selection.
            // An entirely sparse history still needs no physical allocation.
            let final_whiteout =
                revision.source == NOSNAP && (head_whiteout || historical_allocation);
            let data = if zero && !final_whiteout {
                None
            } else {
                Some(if zero { &[][..] } else { &buffer[..] })
            };
            let status =
                self.lane
                    .install_migration_revision(&self.permit, &name, &revision.context, data);
            if status != 0 && status != -libc::ERANGE {
                return Err(MigrationHistoryError::Status(status));
            }
        }
        check_copy(&self.permit, self.generation)
    }

    /// Reconstruct source revisions in destination object coordinates. Source
    /// and destination stripe geometry are independent. Zero-only objects are
    /// removed, preserving older snapshot clones via the explicit COW context.
    /// Progress errors leave every map invalid and the migration resumable.
    pub(crate) fn run(
        &mut self,
        mut read: impl FnMut(u64, u64, &mut [u8]) -> Result<(), c_int>,
        mut progress: impl FnMut(u64, u64) -> c_int,
    ) -> Result<(), MigrationHistoryError> {
        self.complete = false;
        let count = self
            .layout
            .clone()
            .with_image_size(self.copy_extent)
            .object_count();
        let status = progress(0, count);
        if status < 0 {
            return Err(MigrationHistoryError::Status(status));
        }
        check_copy(&self.permit, self.generation)?;
        let mut buffer = Vec::new();
        for number in 0..count {
            self.copy_object(number, false, &mut buffer, None, &mut read)?;
            let status = progress(number + 1, count);
            if status < 0 {
                return Err(MigrationHistoryError::Status(status));
            }
            check_copy(&self.permit, self.generation)?;
        }
        if self.maps.is_empty() {
            check_copy(&self.permit, self.generation)?;
            self.complete = true;
            return Ok(());
        }
        self.contexts.select_data_snapshot(SNAPDIR);
        // One physical history query feeds every selected-revision map,
        // including extra local snapshots and grown HEAD's zero tail.
        for number in 0..self.layout.object_count() {
            check_copy(&self.permit, self.generation)?;
            let mut name = Vec::new();
            self.layout.write_object_name(number, &mut name);
            let name = CString::new(name).map_err(|_| -libc::EIO)?;
            let revisions = match self.contexts.list_data_object_revisions(&name) {
                Ok(revisions) => revisions,
                Err(status) if status == -libc::ENOENT => opwire::ObjListSnapResponse::default(),
                Err(status) => return Err(MigrationHistoryError::Status(status)),
            };
            for revision in &mut self.maps {
                if number < revision.map.object_count() {
                    revision
                        .map
                        .note_confirmed_state(
                            number,
                            revision.plan.state(&revisions).map_err(map_decode_errno)?,
                        )
                        .map_err(map_decode_errno)?;
                }
            }
        }
        check_copy(&self.permit, self.generation)?;
        self.complete = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn striped_layout(size: u64) -> ImageLayout {
        ImageLayout::from_header_with_stripe(
            &rustyrbd::ImageHeader {
                order: 3,
                size,
                features: 2,
                incompatible_features: 2,
                object_prefix: b"rbd_data.history".to_vec(),
                data_pool_id: -1,
            },
            Some(rustyrbd::StripeGeometry { unit: 4, count: 3 }),
        )
        .unwrap()
    }

    #[test]
    fn striped_history_preserves_logical_offsets_and_truncated_tails() {
        let mut buffer = vec![255; 32];
        let read = |logical: u64, bytes: &mut [u8]| {
            for (index, byte) in bytes.iter_mut().enumerate() {
                *byte = logical as u8 + index as u8;
            }
            Ok(())
        };
        let layout = striped_layout(23);
        assert_eq!(layout.object_count(), 3); // scalar ceil(23/8) only coincidentally matches here
        materialize_object(&layout, 0, &mut buffer, read).unwrap();
        assert_eq!(buffer, [0, 1, 2, 3, 12, 13, 14, 15]);
        materialize_object(&layout, 2, &mut buffer, read).unwrap();
        assert_eq!(buffer, [8, 9, 10, 11, 20, 21, 22]);
        let old = striped_layout(10);
        assert_eq!(old.object_count(), 3); // ceil(10/8) would lose the third object
        materialize_object(&old, 2, &mut buffer, read).unwrap();
        assert_eq!(buffer, [8, 9]);
        materialize_object(&striped_layout(4), 2, &mut buffer, read).unwrap();
        assert!(buffer.is_empty());
    }

    /// Copyup into an encrypted destination encrypts DATA spans with the
    /// destination key, keeps header-area bytes raw, and turns a zeroed
    /// extent into ciphertext instead of a hole (spec ffi-encryption "Copyup").
    #[test]
    fn copyup_encrypts_data_spans_with_the_destination_key_only() {
        let layout = ImageLayout::from_header(&rustyrbd::ImageHeader {
            order: 12,
            size: 8192 + 3 * 4096,
            features: 0,
            incompatible_features: 0,
            object_prefix: b"rbd_data.copyup".to_vec(),
            data_pool_id: -1,
        })
        .unwrap();
        let crypto = rustyrbd::luks::Cryptor::new(&[7u8; 32], 8192, 512).unwrap();
        let plaintext: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();

        // The first DATA object (object 2) becomes ciphertext under the
        // destination key at its DATA offset.
        let mut buffer = plaintext.clone();
        encrypt_materialized_object(&layout, 2, &mut buffer, &crypto, 8192).unwrap();
        assert_ne!(buffer, plaintext, "DATA bytes must be stored encrypted");
        let mut round = buffer.clone();
        crypto.crypt_blocks(&mut round, 0, true).unwrap();
        assert_eq!(round, plaintext, "destination key round trip");

        // A zeroed DATA extent is not a hole: the stored bytes are ciphertext.
        let mut zeros = vec![0u8; 4096];
        encrypt_materialized_object(&layout, 2, &mut zeros, &crypto, 8192).unwrap();
        assert!(zeros.iter().any(|byte| *byte != 0));

        // A header-area object stays a raw copy.
        let mut header_area = vec![0xa5u8; 4096];
        encrypt_materialized_object(&layout, 0, &mut header_area, &crypto, 8192).unwrap();
        assert_eq!(header_area, vec![0xa5u8; 4096]);
    }

    /// A striped destination encrypts each DATA span at its own DATA offset,
    /// leaves header-area spans raw, and handles a mid-unit image end.
    #[test]
    fn striped_copyup_encrypts_each_data_span_at_its_data_offset() {
        // order 3, stripe unit 4, count 3: one stripe period is 12 bytes, so
        // 8196 is a valid data offset and object 1023 straddles it.
        let layout = striped_layout(8196 + 1);
        let crypto = rustyrbd::luks::Cryptor::new(&[9u8; 32], 8196, 512).unwrap();
        // Object 0 holds only header-area bytes: it stays a raw copy.
        let mut header_area = vec![0x5au8; 8];
        encrypt_materialized_object(&layout, 0, &mut header_area, &crypto, 8196).unwrap();
        assert_eq!(header_area, vec![0x5au8; 8]);

        // Object 1023 holds raw [8184, 8188) (header) and [8196, 8197)
        // (DATA): the header prefix stays raw and the DATA byte is a padded
        // ciphertext block.
        let mut object = vec![0x5au8; 5];
        encrypt_materialized_object(&layout, 1023, &mut object, &crypto, 8196).unwrap();
        assert_eq!(&object[..4], &[0x5au8; 4], "header prefix stays raw");
        // The DATA byte is the first byte of the complete encrypted block at
        // DATA offset 0 (a partial block is not a valid ciphertext).
        let mut block = [0u8; 16];
        block[0] = 0x5a;
        crypto.crypt_blocks(&mut block, 0, false).unwrap();
        assert_eq!(object[4], block[0]);
    }

    #[test]
    fn source_interval_error_stops_materialization_before_next_span() {
        let mut spans = 0;
        let status = materialize_object(&striped_layout(23), 0, &mut Vec::new(), |_, _| {
            spans += 1;
            Err(-libc::EIO)
        });
        assert_eq!(status, Err(-libc::EIO));
        assert_eq!(spans, 1);
    }

    #[test]
    fn completed_clone_only_history_is_authoritative_but_exists_is_not() {
        use opwire::{CloneInfo, ObjListSnapResponse};
        let mut history = ObjListSnapResponse {
            seq: 11,
            clones: vec![CloneInfo {
                cloneid: NOSNAP,
                ..Default::default()
            }],
        };
        assert!(!history_complete(&history, 21)); // exists after only the middle revision
        history.seq = 21;
        assert!(history_complete(&history, 21));
        history.clones[0] = CloneInfo {
            cloneid: 21,
            snaps: vec![11, 21],
            ..Default::default()
        };
        assert!(history_complete(&history, 21)); // HEAD DNE, surviving clones are still authoritative
        history.clones.clear();
        assert!(!history_complete(&history, 21));
        assert!(!history_complete(&ObjListSnapResponse::default(), 0));
    }

    #[test]
    fn local_snapshots_extend_runtime_endpoint_without_persisted_source_rows() {
        let source = [(100, 11, 1), (200, 21, 2)];
        let actual = [(11, 1), (21, 2), (31, 4), (41, 5)];
        let runtime = runtime_history(&source, 4, (5, &actual)).unwrap();
        assert_eq!(runtime.ids, [11, 21, 31, 41]);
        assert_eq!(runtime.head_boundary, 31);
        assert_eq!(runtime.head_revision_size, 4);
        assert_eq!(runtime.overlap, 4);
        let contexts = revision_contexts(&source).unwrap();
        assert_eq!(contexts.last().unwrap().sequence, 21);
        assert_eq!(contexts.last().unwrap().ids, [21, 11]);
    }

    #[test]
    fn resize_keeps_original_overlap_and_historical_snapshot_geometry() {
        let source = [(100, 11, 1), (200, 21, 2)];
        let actual = [(11, 1), (21, 2)];
        let grow = runtime_history(&source, 4, (5, &actual)).unwrap();
        assert_eq!(grow.head_boundary, NOSNAP);
        assert_eq!(grow.head_revision_size, 5);
        assert_eq!(grow.overlap, 4);
        let shrink = runtime_history(&source, 4, (1, &actual)).unwrap();
        assert_eq!(shrink.head_revision_size, 1);
        assert_eq!(shrink.overlap, 2); // older snapshot extent remains materialized
        assert!(runtime_history(&source, 4, (5, &[(11, 1), (21, 3)])).is_err());
        assert!(runtime_history(&source, 4, (5, &[(11, 1)])).is_err());
    }

    #[test]
    fn write_context_excludes_mapped_snapshot_boundary() {
        let contexts = revision_contexts(&[(100, 11, 1), (200, 21, 2)]).unwrap();
        assert_eq!(
            contexts
                .iter()
                .map(|c| (c.sequence, c.ids.clone()))
                .collect::<Vec<_>>(),
            vec![(0, vec![]), (11, vec![11]), (21, vec![21, 11])]
        );
    }

    #[test]
    fn malformed_or_non_monotonic_snap_maps_are_rejected() {
        for snapshots in [
            vec![(100, 0, 1)],
            vec![(100, 11, 1), (100, 21, 2)],
            vec![(100, 21, 1), (200, 11, 2)],
            vec![(NOSNAP, 11, 1)],
        ] {
            assert!(revision_contexts(&snapshots).is_err());
        }
        let contexts = revision_contexts(&[]).unwrap();
        assert_eq!(contexts[0].sequence, 0);
        assert!(contexts[0].ids.is_empty());
    }
}
