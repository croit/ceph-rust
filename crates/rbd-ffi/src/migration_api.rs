// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned C migration entry points (prepare, execute, abort, commit, status)
//! on the pool + image-name basis, staged through the on-disk
//! `MigrationSpec`. Native import and ordinary migration are implemented in
//! bounded stages; execute, commit and abort (import-only and paired) execute
//! their planner stage list, while own prepare and the live qualifications
//! remain tracked in the open-issues review.

use crate::{
    clone_copy_api::{destination_pool_option, remove_child_image},
    create_api::{create_import_destination, normalize_features},
    image_api::{
        context_errno, head_errno,
        migration::{
            MIGRATION_HEADER_TYPE_DST, MIGRATION_HEADER_TYPE_SRC, MIGRATION_STATE_ABORTING,
            MIGRATION_STATE_EXECUTED, MIGRATION_STATE_EXECUTING, MIGRATION_STATE_PREPARED,
            MIGRATION_STATE_PREPARING, MIRROR_IMAGE_MODE_JOURNAL, MigrationSpec,
            dec_migration_spec, enc_migration_spec,
        },
        open_read_only_with_pair, read_errno, snapshot_errno,
        wire::alloc_string,
    },
    image_options::{self, Value},
    migration_import::{
        CodecReadSession, CodecSource, ImportGeometry, ImportSourceSnapshot, ImportSpecKind,
        parse_import_spec,
    },
    rados_context::{MigrationConfigKeys, MonCommand, RadosContextPair, Remote},
};
use rustyrados::diag;
use rustyrbd::migration_store::{
    DestinationImage, MigrationAbortStore, MigrationCommitStore, MigrationImportStore,
    MigrationStore, MigrationStoreRead,
};
use rustyrbd::migration_terminal::{
    ChildrenState, Endpoint, GroupState, HEADER_TYPE_DST, HEADER_TYPE_SRC, ImageFormat, ImageRef,
    Invocation, MIRROR_MODE_JOURNAL, MIRROR_MODE_SNAPSHOT, MigrationRecord, MirrorState,
    NameMapping, Observation, Plan, PoolMode, SnapshotSet, Stage, TRASH_SOURCE_MIGRATION,
    TRASH_STATE_MOVING, TRASH_STATE_NORMAL, TRASH_STATE_RESTORING,
};
use rustyrbd::migration_terminal::{
    STATE_ABORTING as CLS_STATE_ABORTING, STATE_EXECUTED as CLS_STATE_EXECUTED,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{CStr, CString, c_char, c_int, c_void},
    ptr,
    sync::Arc,
};

/// The pinned `librbd_progress_fn_t`: `(offset, total, arg)`.
type Progress = Option<unsafe extern "C" fn(u64, u64, *mut c_void) -> c_int>;

/// C `rbd_image_migration_status_t`: caller-owned strings plus the two pool
/// ids and the state.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RbdImageMigrationStatus {
    pub source_pool_id: i64,
    pub source_pool_namespace: *mut c_char,
    pub source_image_name: *mut c_char,
    pub source_image_id: *mut c_char,
    pub dest_pool_id: i64,
    pub dest_pool_namespace: *mut c_char,
    pub dest_image_name: *mut c_char,
    pub dest_image_id: *mut c_char,
    pub state: i32,
    pub state_description: *mut c_char,
}

/// Pinned `rbd_image_migration_state_t` values.
const STATE_UNKNOWN: i32 = -1;
const STATE_ERROR: i32 = 0;
const STATE_PREPARING: i32 = 1;
const STATE_PREPARED: i32 = 2;
const STATE_EXECUTING: i32 = 3;
const STATE_EXECUTED: i32 = 4;
const STATE_ABORTING: i32 = 5;

// Pinned image-option names (librbd.h).
const OPT_FORMAT: c_int = 0;
const OPT_FEATURES: c_int = 1;
const OPT_ORDER: c_int = 2;
const OPT_STRIPE_UNIT: c_int = 3;
const OPT_STRIPE_COUNT: c_int = 4;
const OPT_FLATTEN: c_int = 11;

const FEATURES_ALL: u64 = 0xfff;
const FEATURE_MIGRATING: u64 = 1 << 9;
const FEATURE_JOURNALING: u64 = 1 << 6;

#[derive(Clone, Debug, PartialEq, Eq)]
enum NativePool {
    Name(String),
    Id(i64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum NativeSnapshot {
    Name(String),
    Id(u64),
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct NativeImportSpec {
    image_name: String,
    image_id: Option<String>,
    pool: NativePool,
    pool_namespace: String,
    snapshot: NativeSnapshot,
    cluster_name: Option<String>,
    client_name: Option<String>,
    mon_host: Option<String>,
    key: Option<String>,
}

fn optional_string(
    object: &serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Result<Option<String>, c_int> {
    match object.get(field) {
        None => Ok(None),
        Some(serde_json::Value::String(value)) if !value.contains('\0') => Ok(Some(value.clone())),
        _ => Err(-libc::EINVAL),
    }
}

fn numeric_id(value: &serde_json::Value, max: u64) -> Result<u64, c_int> {
    let value = match value {
        serde_json::Value::Number(number) => number.as_u64().ok_or(-libc::EINVAL)?,
        serde_json::Value::String(text) if !text.is_empty() => {
            text.parse::<u64>().map_err(|_| -libc::EINVAL)?
        }
        _ => return Err(-libc::EINVAL),
    };
    if value > max {
        return Err(-libc::EINVAL);
    }
    Ok(value)
}

impl std::fmt::Debug for NativeImportSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeImportSpec")
            .field("image_name", &self.image_name)
            .field("image_id", &self.image_id)
            .field("pool", &self.pool)
            .field("pool_namespace", &self.pool_namespace)
            .field("snapshot", &self.snapshot)
            .field("cluster_name", &self.cluster_name)
            .field("client_name", &self.client_name)
            .field("mon_host", &self.mon_host)
            .field(
                "key",
                &self
                    .key
                    .as_ref()
                    .map(|k| format!("<redacted {} bytes>", k.len())),
            )
            .finish()
    }
}

pub(crate) fn parse_native_import_spec(bytes: &[u8]) -> Result<NativeImportSpec, c_int> {
    let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| -libc::EBADMSG)?;
    let object = value.as_object().ok_or(-libc::EBADMSG)?;
    match object.get("type").and_then(serde_json::Value::as_str) {
        Some("native") => {}
        Some(_) => return Err(-libc::ENOSYS),
        None => return Err(-libc::EINVAL),
    }
    let image_name = optional_string(object, "image_name")?.ok_or(-libc::EINVAL)?;
    let image_id = optional_string(object, "image_id")?.filter(|id| !id.is_empty());
    if image_name.is_empty() && image_id.is_none() {
        return Err(-libc::EINVAL);
    }
    let pool_name = optional_string(object, "pool_name")?;
    let pool_id = object
        .get("pool_id")
        .map(|value| numeric_id(value, i64::MAX as u64).map(|id| id as i64))
        .transpose()?;
    let pool = match (pool_name, pool_id) {
        (Some(name), None) if !name.is_empty() => NativePool::Name(name),
        (None, Some(id)) => NativePool::Id(id),
        _ => return Err(-libc::EINVAL),
    };
    let pool_namespace = optional_string(object, "pool_namespace")?.unwrap_or_default();
    let snap_name = optional_string(object, "snap_name")?;
    let snap_id = object
        .get("snap_id")
        .map(|value| numeric_id(value, opwire::NOSNAP - 1))
        .transpose()?;
    let snapshot = match (snap_name, snap_id) {
        (Some(name), None) if !name.is_empty() => NativeSnapshot::Name(name),
        (None, Some(id)) => NativeSnapshot::Id(id),
        _ => return Err(-libc::EINVAL),
    };
    let cluster_name = optional_string(object, "cluster_name")?;
    let client_name = optional_string(object, "client_name")?.filter(|name| !name.is_empty());
    let mon_host = optional_string(object, "mon_host")?;
    let key = optional_string(object, "key")?;
    match (&mon_host, &key, &cluster_name, &client_name) {
        (Some(host), Some(key), None, _) if !host.is_empty() && !key.is_empty() => {}
        (None, None, Some(cluster), _) if !cluster.is_empty() => {}
        (None, None, None, None) => {}
        _ => return Err(-libc::EINVAL),
    }
    if let Some(client) = &client_name
        && (cephx::none::EntityName::parse(client).is_none()
            || (cluster_name.is_none() && mon_host.is_none()))
    {
        return Err(-libc::EINVAL);
    }
    Ok(NativeImportSpec {
        image_name,
        image_id,
        pool,
        pool_namespace,
        snapshot,
        cluster_name,
        client_name,
        mon_host,
        key,
    })
}

/// Crypto slots of one migration source chain: index 0 is the source itself,
/// later indexes are its ancestors in chain order. Every native-import view of
/// one destination handle aliases the same slots, so a chain published by one
/// `rbd_encryption_load2` call is visible to views opened later (a selected
/// destination snapshot) without a second load.
pub(crate) struct NativeSourceChain {
    slots: Vec<Arc<arc_swap::ArcSwapOption<rustyrbd::luks::Cryptor>>>,
}

impl std::fmt::Debug for NativeSourceChain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeSourceChain")
            .field("slots", &self.slots.len())
            .finish()
    }
}

impl NativeSourceChain {
    pub(crate) fn new(positions: usize) -> Self {
        Self {
            slots: (0..positions)
                .map(|_| Arc::new(arc_swap::ArcSwapOption::empty()))
                .collect(),
        }
    }

    pub(crate) fn slot(
        &self,
        index: usize,
    ) -> Option<&Arc<arc_swap::ArcSwapOption<rustyrbd::luks::Cryptor>>> {
        self.slots.get(index)
    }
}

pub(crate) struct NativeSourceReader {
    handle: Box<crate::image_api::ImageHandle>,
    pool_id: i64,
    pool_namespace: Vec<u8>,
    image_name: Vec<u8>,
    image_id: Vec<u8>,
    /// On-disk format of the source: a format-1 source is addressed by name
    /// and has no image ID.
    format: ImageFormat,
    snapshot_id: u64,
    selected_size: u64,
    head_size: u64,
    snapshots: Vec<ImportSourceSnapshot>,
    /// Crypto slots shared with every view of the destination handle.
    chain: Arc<NativeSourceChain>,
    // Keep the remote connection last so all retained source ioctx/image
    // views drop before the remote cluster shuts down.
    _remote: Option<Remote>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum ImportSourceRevision {
    Selected,
    Snapshot(u64),
    Head,
}

#[derive(Clone)]
struct ImportBacking {
    snap_seqs: Vec<(u64, u64)>,
    state: u8,
    source_image_name: Vec<u8>,
    source_image_id: Vec<u8>,
    /// The prepared destination geometry. Codec reads and copyup install the
    /// prepared sizes, not the reopened source file's current sizes.
    geometry: ImportGeometry,
}

/// One immutable import source revision retained for a destination view.
///
/// The source format was dispatched once, when the import was opened: a
/// native RBD source keeps one bound read handle per revision, while a
/// `raw`/`qcow` codec reads through the prepared geometry, so `handle` is
/// absent for a codec source.
pub(crate) struct ImportView {
    // Drop all bound read handles before the source reader's remote cluster.
    handle: Option<Box<crate::image_api::ImageHandle>>,
    // This private DATA context is selected to SNAPDIR once and never shares
    // the active image read/write lane. It proves which imported revision an
    // existing physical object contains before returning that object's bytes.
    history_contexts: RadosContextPair,
    reader: ImportSource,
    backing: ImportBacking,
    revision: ImportSourceRevision,
    /// Read-path tests answer the physical revision from this object list
    /// instead of a provider request (`list_data_object_revisions` needs a
    /// live provider); `None` in production.
    #[cfg(test)]
    installed: Option<Vec<Vec<u8>>>,
}

impl std::fmt::Debug for ImportView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportView")
            .field("revision", &self.revision)
            .field("source_image_id", &self.backing.source_image_id)
            .finish()
    }
}

impl ImportBacking {
    fn open_revision(
        &self,
        contexts: &RadosContextPair,
        reader: ImportSource,
        revision: ImportSourceRevision,
    ) -> Result<Box<ImportView>, c_int> {
        let snapshot_ids: Vec<u64> = self.snap_seqs.iter().map(|(source, _)| *source).collect();
        let current_ids: Vec<u64> = reader
            .snapshots()
            .iter()
            .map(|snapshot| snapshot.id)
            .collect();
        let (image_name, image_id) = reader.identity();
        if image_id != self.source_image_id
            || image_name != self.source_image_name
            || current_ids != snapshot_ids
        {
            return Err(-libc::ESTALE);
        }
        let history_contexts = contexts.duplicate_write_pair().map_err(context_errno)?;
        history_contexts.select_data_snapshot(opwire::SNAPDIR);
        let handle = reader.open_revision_handle(revision)?;
        Ok(Box::new(ImportView {
            handle,
            history_contexts,
            reader,
            backing: self.clone(),
            revision,
            #[cfg(test)]
            installed: None,
        }))
    }
}

#[cfg(test)]
impl ImportView {
    /// A view over an in-memory native source for the read-path tests: `head`
    /// is the reader's own HEAD handle, `revision` the handle the bound
    /// revision reads through (both over the fake provider, whose object store
    /// the test fills), `source_size` the source DATA size, and `installed`
    /// the destination objects whose imported revision is complete.
    pub(crate) fn for_test(
        history_contexts: RadosContextPair,
        head: Box<crate::image_api::ImageHandle>,
        revision: Box<crate::image_api::ImageHandle>,
        source_size: u64,
        installed: Vec<Vec<u8>>,
    ) -> Box<Self> {
        Box::new(Self {
            handle: Some(revision),
            history_contexts,
            reader: ImportSource::Native(NativeSourceReader {
                handle: head,
                pool_id: 7,
                pool_namespace: b"ns".to_vec(),
                image_name: b"source".to_vec(),
                image_id: b"source".to_vec(),
                format: ImageFormat::V2,
                snapshot_id: opwire::NOSNAP,
                selected_size: source_size,
                head_size: source_size,
                snapshots: Vec::new(),
                chain: Arc::new(NativeSourceChain::new(1)),
                _remote: None,
            }),
            backing: ImportBacking {
                snap_seqs: Vec::new(),
                state: MIGRATION_STATE_PREPARED,
                source_image_name: b"source".to_vec(),
                source_image_id: b"source".to_vec(),
                geometry: ImportGeometry {
                    head_size: source_size,
                    snapshots: Vec::new(),
                },
            },
            revision: ImportSourceRevision::Selected,
            installed: Some(installed),
        })
    }
}

fn selected_source_snapshot(snapshot_id: u64) -> Option<u64> {
    (snapshot_id != opwire::NOSNAP).then_some(snapshot_id)
}

impl ImportView {
    /// The actual bound source revision used for inherited diff allocation.
    /// The borrow retains this view's source and remote-cluster ownership.
    /// A codec source has no bound image, so it contributes no inheritance.
    #[cfg(feature = "experimental-write")]
    pub(crate) fn diff_source_view(&self) -> Option<&crate::image_api::ImageHandle> {
        self.handle.as_deref()
    }

    /// The persisted migration state this view was opened at.
    pub(crate) fn migration_state(&self) -> u8 {
        self.backing.state
    }

    pub(crate) fn head_size(&self) -> u64 {
        self.backing.geometry.head_size
    }

    /// The bound source revision's handle: the authoritative read path for its
    /// raw header and its DATA range. A codec source has none.
    pub(crate) fn source_handle(&self) -> Option<&crate::image_api::ImageHandle> {
        self.handle.as_deref()
    }

    /// Whether the source revision itself has a parent (clone magic header).
    pub(crate) fn source_parented(&self) -> bool {
        self.handle
            .as_deref()
            .is_some_and(crate::image_api::ImageHandle::head_parented)
    }

    /// Read this source revision's raw bytes at the same raw offset (the
    /// header area), bypassing payload crypto, with a zero-filled tail. Only a
    /// native source has a raw header; a codec source is never offset.
    #[cfg(feature = "experimental-write")]
    pub(crate) fn read_raw_into(&self, offset: u64, output: &mut [u8]) -> Result<(), c_int> {
        let handle = self.handle.as_deref().ok_or(-libc::EOPNOTSUPP)?;
        let layout = handle.layout();
        let contexts = handle.contexts();
        let mut done = 0u64;
        while done < output.len() as u64 {
            let extent = layout
                .first_extent(offset + done, output.len() as u64 - done)
                .ok_or(-libc::EIO)?;
            let count = extent.length.min(i32::MAX as u64) as usize;
            if count == 0 {
                return Err(-libc::EIO);
            }
            let mut name = Vec::new();
            layout.write_object_name(extent.object_number, &mut name);
            let object = std::ffi::CString::new(name).map_err(|_| -libc::EIO)?;
            let read = unsafe {
                contexts.read_data_object(
                    object.as_ptr(),
                    output[done as usize..].as_mut_ptr().cast(),
                    count,
                    extent.object_offset,
                )
            };
            if read == -libc::ENOENT {
                output[done as usize..done as usize + count].fill(0);
            } else if read < 0 || read as usize > count {
                return Err(if read < 0 { read } else { -libc::EIO });
            } else {
                output[done as usize + read as usize..done as usize + count].fill(0);
            }
            done += count as u64;
        }
        Ok(())
    }

    /// The source revision's opened parent layers, child to ancestor.
    pub(crate) fn source_parent_layers(&self) -> &[crate::image_api::ParentLayer] {
        self.handle
            .as_deref()
            .map_or(&[], crate::image_api::ImageHandle::parent_layers)
    }

    /// The crypto slots this view shares with every other view of the handle.
    /// A codec source has no loaded format chain.
    pub(crate) fn chain(&self) -> Option<Arc<NativeSourceChain>> {
        self.reader.chain()
    }

    /// Publish one loaded source chain layer (`0` = the source itself) into the
    /// shared slot, so every view of the handle reads through it.
    pub(crate) fn publish_source_cryptor(
        &self,
        index: usize,
        cryptor: rustyrbd::luks::Cryptor,
    ) -> Result<(), c_int> {
        self.reader.publish_source_cryptor(index, cryptor)
    }

    pub(crate) fn migration_snapshots(&self) -> Result<Vec<(u64, u64, u64)>, c_int> {
        let sizes = &self.backing.geometry.snapshots;
        if sizes.len() != self.backing.snap_seqs.len() {
            return Err(-libc::ESTALE);
        }
        let mut result = Vec::new();
        result
            .try_reserve_exact(sizes.len())
            .map_err(|_| -libc::ENOMEM)?;
        for ((source_id, destination_id), (observed_source_id, size)) in self
            .backing
            .snap_seqs
            .iter()
            .copied()
            .zip(sizes.iter().copied())
        {
            if source_id != observed_source_id {
                return Err(-libc::ESTALE);
            }
            result.push((source_id, destination_id, size));
        }
        Ok(result)
    }

    pub(crate) fn final_destination_boundary(&self) -> u64 {
        self.backing
            .snap_seqs
            .iter()
            .map(|(_, destination)| *destination)
            .rfind(|destination| *destination < opwire::NOSNAP)
            .unwrap_or(0)
    }

    pub(crate) fn destination_snapshot_ids(&self) -> impl DoubleEndedIterator<Item = u64> + '_ {
        self.backing
            .snap_seqs
            .iter()
            .map(|(_, destination)| *destination)
    }

    /// Check whether one physical destination object contains this view's
    /// imported revision. A present object can belong to an earlier source
    /// revision while execute is installing history; such bytes must not be
    /// returned as a successful read of this later view. This intentionally
    /// performs one additional object-history request per active-import read;
    /// no completion cache is published until its cross-handle invalidation
    /// contract is pinned.
    pub(crate) fn object_revision_complete(&self, object: &CStr) -> Result<bool, c_int> {
        #[cfg(test)]
        if let Some(installed) = &self.installed {
            return Ok(installed
                .iter()
                .any(|name| name.as_slice() == object.to_bytes()));
        }
        let required_sequence = required_import_sequence(&self.backing.snap_seqs, self.revision)?;
        let history = match self.history_contexts.list_data_object_revisions(object) {
            Ok(history) => history,
            Err(status) if status == -libc::ENOENT => return Ok(false),
            Err(status) => return Err(status),
        };
        // Empty/absent snapsets are not proof, even for required sequence 0.
        Ok(imported_revision_complete(
            history.seq,
            !history.clones.is_empty(),
            required_sequence,
        ))
    }

    /// Bind mutation copyup to the source's current HEAD, independently of
    /// the selected-view fallback used for ordinary PREPARED reads.
    pub(crate) fn read_session_for_mutation(&self) -> ImportReadSession<'_> {
        self.reader
            .read_session_with_head(&self.backing.geometry, ImportSourceRevision::Head)
    }

    /// Read this source view at one logical offset and zero-fill past its EOF.
    pub(crate) unsafe fn read_into(
        &self,
        offset: u64,
        length: usize,
        buffer: *mut c_char,
    ) -> Result<(), c_int> {
        unsafe { self.read_into_for_state(self.backing.state, offset, length, buffer) }
    }

    pub(crate) unsafe fn read_into_for_state(
        &self,
        _migration_state: u8,
        offset: u64,
        length: usize,
        buffer: *mut c_char,
    ) -> Result<(), c_int> {
        let source_snapshot_id = match self.revision {
            ImportSourceRevision::Selected => {
                selected_source_snapshot(self.reader.selected_snapshot_id())
            }
            ImportSourceRevision::Snapshot(id) => Some(id),
            ImportSourceRevision::Head => None,
        };
        let source_size = self
            .reader
            .revision_size(&self.backing.geometry, source_snapshot_id)?;
        // DATA offsets: the readable prefix ends at the source's DATA size,
        // its raw size minus the loaded data offset (zero for a codec).
        let raw = offset
            .checked_add(self.reader.data_offset())
            .ok_or(-libc::EOVERFLOW)?;
        let readable = source_size.saturating_sub(raw).min(length as u64) as usize;
        if readable != 0 {
            match self.handle.as_deref() {
                Some(handle) => unsafe {
                    read_native_source_handle(handle, offset, readable, buffer)?
                },
                None => {
                    let source = self.reader.codec().ok_or(-libc::EIO)?;
                    let snap_id =
                        source_snapshot_id.unwrap_or(rustyrbd::migration_source::CEPH_NOSNAP);
                    let output =
                        unsafe { std::slice::from_raw_parts_mut(buffer.cast::<u8>(), readable) };
                    source.read(snap_id, offset, output)?;
                }
            }
        }
        if readable < length {
            unsafe { std::ptr::write_bytes(buffer.add(readable), 0, length - readable) };
        }
        Ok(())
    }
}

impl crate::parent_read::MigrationSource for ImportView {
    fn revision_complete(&self, object: &CStr) -> Result<bool, c_int> {
        self.object_revision_complete(object)
    }

    fn source_plaintext(&self) -> bool {
        self.reader
            .chain()
            .is_none_or(|chain| chain.slot(0).is_some_and(|slot| slot.load().is_some()))
    }

    fn read_source(&self, offset: u64, output: &mut [u8]) -> Result<(), c_int> {
        // SAFETY: `output` is an exclusively borrowed, writable slice.
        unsafe { self.read_into(offset, output.len(), output.as_mut_ptr().cast()) }
    }
}

fn required_import_sequence(
    snap_seqs: &[(u64, u64)],
    revision: ImportSourceRevision,
) -> Result<u64, c_int> {
    match revision {
        ImportSourceRevision::Snapshot(source_id) => {
            let index = snap_seqs
                .iter()
                .position(|(id, _)| *id == source_id)
                .ok_or(-libc::ESTALE)?;
            Ok(index
                .checked_sub(1)
                .map(|previous| snap_seqs[previous].1)
                .unwrap_or(0))
        }
        ImportSourceRevision::Selected | ImportSourceRevision::Head => Ok(snap_seqs
            .iter()
            .map(|(_, destination)| *destination)
            .rfind(|destination| *destination < opwire::NOSNAP)
            .unwrap_or(0)),
    }
}

fn imported_revision_complete(sequence: u64, has_clones: bool, required: u64) -> bool {
    has_clones && sequence >= required
}

impl NativeSourceReader {
    /// The source's loaded DATA offset; `0` while no format is loaded, which
    /// makes its DATA and raw coordinates identical.
    pub(crate) fn source_data_offset(&self) -> u64 {
        self.handle
            .read_only_cryptor
            .load()
            .as_ref()
            .map_or(0, |crypto| crypto.data_offset())
    }

    fn open_revision_view(
        &self,
        revision: ImportSourceRevision,
    ) -> Result<Box<crate::image_api::ImageHandle>, c_int> {
        let contexts = self
            .handle
            .contexts()
            .duplicate_metadata_pair()
            .map_err(context_errno)?;
        // A format-1 source is opened by name with the old-format flag; the
        // same-name format-2 destination of a migration owns `rbd_id.<name>`,
        // so the ordinary name resolution must not be used here.
        let legacy_snapshot = match (self.format, revision) {
            (ImageFormat::V1, ImportSourceRevision::Snapshot(id)) => Some(id),
            (ImageFormat::V1, ImportSourceRevision::Selected)
                if self.snapshot_id != opwire::NOSNAP =>
            {
                Some(self.snapshot_id)
            }
            _ => None,
        };
        let mut handle = if self.format == ImageFormat::V1 {
            match legacy_snapshot {
                Some(id) => crate::image_api::open_legacy_snapshot_view_by_id(
                    contexts,
                    &self.image_name,
                    id,
                )?,
                None => crate::image_api::open_read_only_legacy(contexts, &self.image_name, None)?,
            }
        } else {
            match revision {
                ImportSourceRevision::Selected if self.snapshot_id == opwire::NOSNAP => {
                    open_read_only_with_pair(contexts, &self.image_id, true, None)?
                }
                ImportSourceRevision::Selected => crate::image_api::open_read_only_by_snapshot_id(
                    contexts,
                    &self.image_id,
                    self.snapshot_id,
                )?,
                ImportSourceRevision::Snapshot(id) => {
                    crate::image_api::open_read_only_by_snapshot_id(contexts, &self.image_id, id)?
                }
                ImportSourceRevision::Head => {
                    open_read_only_with_pair(contexts, &self.image_id, true, None)?
                }
            }
        };
        // A view opened after the load aliases the shared source crypto chain,
        // so it reads DATA through the same formats (spec ffi-encryption
        // "Migration destination with a loaded format": publication covers
        // every handle of the view).
        handle.inherit_chain(&self.chain);
        Ok(handle)
    }

    pub(crate) fn revision_size(&self, source_snapshot_id: Option<u64>) -> Result<u64, c_int> {
        match source_snapshot_id {
            None => Ok(self.head_size),
            Some(id) if id == self.snapshot_id => Ok(self.selected_size),
            Some(id) => self
                .snapshots
                .iter()
                .find_map(|snapshot| (snapshot.id == id).then_some(snapshot.size))
                .ok_or(-libc::ENOENT),
        }
    }

    pub(crate) fn snapshot_sizes(&self) -> Vec<(u64, u64)> {
        self.snapshots
            .iter()
            .map(|snapshot| (snapshot.id, snapshot.size))
            .collect()
    }
}

/// One opened import source: the native RBD reader or a `raw`/`qcow` codec
/// over the `file` stream. The format is dispatched once, at open; every later
/// call goes through this enum.
pub(crate) enum ImportSource {
    Native(NativeSourceReader),
    Codec(CodecSource),
}

impl ImportSource {
    /// Open an import source from its already-classified spec. `expected_size`
    /// is the destination size at prepare for an execute-time reopen.
    fn open(
        local: &RadosContextPair,
        kind: ImportSpecKind,
        chain: Option<Arc<NativeSourceChain>>,
        expected_size: Option<u64>,
    ) -> Result<Self, c_int> {
        match kind {
            ImportSpecKind::Native(spec) => {
                let reader = NativeSourceReader::open(local, &spec, chain)?;
                validate_native_source_selection(
                    &reader.snapshots,
                    reader.snapshot_id,
                    reader.selected_size,
                    &spec.snapshot,
                )?;
                Ok(Self::Native(reader))
            }
            ImportSpecKind::Codec { canonical } => Ok(Self::Codec(CodecSource::open(
                &canonical,
                &MigrationConfigKeys::new(local.metadata_handle()),
                expected_size,
            )?)),
        }
    }

    /// Open the source of one prepare, returning it with the normalized spec
    /// that is persisted in the destination record.
    fn open_for_prepare(
        local: &RadosContextPair,
        kind: ImportSpecKind,
    ) -> Result<(Self, Vec<u8>), c_int> {
        match kind {
            ImportSpecKind::Native(spec) => {
                let reader = NativeSourceReader::open(local, &spec, None)?;
                validate_native_source_selection(
                    &reader.snapshots,
                    reader.snapshot_id,
                    reader.selected_size,
                    &spec.snapshot,
                )?;
                let persisted = normalized_native_import_spec(
                    &spec,
                    reader.pool_id,
                    &reader.image_name,
                    &reader.image_id,
                    reader.snapshot_id,
                )?;
                Ok((Self::Native(reader), persisted))
            }
            ImportSpecKind::Codec { canonical } => {
                let source = CodecSource::open(
                    &canonical,
                    &MigrationConfigKeys::new(local.metadata_handle()),
                    None,
                )?;
                Ok((Self::Codec(source), canonical.into_bytes()))
            }
        }
    }

    /// Open the persisted `source_spec` of an import destination record.
    /// `expected_size` is the destination HEAD size recorded at prepare: the
    /// source must still have it.
    fn open_persisted(
        contexts: &RadosContextPair,
        source_spec: &[u8],
        chain: Option<Arc<NativeSourceChain>>,
        expected_size: Option<u64>,
    ) -> Result<Self, c_int> {
        Self::open(
            contexts,
            parse_import_spec(source_spec)?,
            chain,
            expected_size,
        )
    }

    /// The source HEAD size at open.
    fn head_size(&self) -> u64 {
        match self {
            Self::Native(reader) => reader.head_size,
            Self::Codec(source) => source.head_size(),
        }
    }

    /// The source snapshots, ids ascending.
    fn snapshots(&self) -> &[ImportSourceSnapshot] {
        match self {
            Self::Native(reader) => &reader.snapshots,
            Self::Codec(source) => source.snapshots(),
        }
    }

    /// The source image identity `(name, id)`; empty for a codec source,
    /// which has no RBD identity.
    fn identity(&self) -> (&[u8], &[u8]) {
        match self {
            Self::Native(reader) => (&reader.image_name, &reader.image_id),
            Self::Codec(_) => (&[], &[]),
        }
    }

    /// The source pool namespace; empty for a codec source.
    fn pool_namespace(&self) -> &[u8] {
        match self {
            Self::Native(reader) => &reader.pool_namespace,
            Self::Codec(_) => &[],
        }
    }

    /// The prepared destination geometry of this import.
    ///
    /// A native source reports its own revision sizes. A codec source reports
    /// the prepared HEAD overlap and the destination snapshot sizes, so a
    /// source file changed after prepare cannot silently redefine what
    /// execute installs.
    fn geometry(
        &self,
        destination: &mut RadosContextPair,
        image_id: &[u8],
        overlap: u64,
        snap_seqs: &[(u64, u64)],
    ) -> Result<ImportGeometry, c_int> {
        match self {
            Self::Native(reader) => Ok(ImportGeometry {
                head_size: reader.head_size,
                snapshots: reader.snapshot_sizes(),
            }),
            Self::Codec(_) => Ok(ImportGeometry {
                head_size: overlap,
                snapshots: destination_snapshot_sizes(destination, image_id, snap_seqs)?,
            }),
        }
    }

    /// The size of one revision; `None` is HEAD.
    fn revision_size(
        &self,
        geometry: &ImportGeometry,
        source_snapshot_id: Option<u64>,
    ) -> Result<u64, c_int> {
        match self {
            Self::Native(reader) => reader.revision_size(source_snapshot_id),
            Self::Codec(_) => match source_snapshot_id {
                None => Ok(geometry.head_size),
                Some(id) => geometry.size(id),
            },
        }
    }

    /// The loaded DATA offset of the source format; zero for a codec.
    fn data_offset(&self) -> u64 {
        match self {
            Self::Native(reader) => reader.source_data_offset(),
            Self::Codec(_) => 0,
        }
    }

    /// The native source's selected snapshot id (`CEPH_NOSNAP` for a codec).
    fn selected_snapshot_id(&self) -> u64 {
        match self {
            Self::Native(reader) => reader.snapshot_id,
            Self::Codec(_) => opwire::NOSNAP,
        }
    }

    /// The codec behind this source, if any.
    fn codec(&self) -> Option<&CodecSource> {
        match self {
            Self::Native(_) => None,
            Self::Codec(source) => Some(source),
        }
    }

    /// The native reader behind this source, if any.
    fn native(&self) -> Option<&NativeSourceReader> {
        match self {
            Self::Native(reader) => Some(reader),
            Self::Codec(_) => None,
        }
    }

    /// Bind the read handle of one revision; only a native source has one.
    fn open_revision_handle(
        &self,
        revision: ImportSourceRevision,
    ) -> Result<Option<Box<crate::image_api::ImageHandle>>, c_int> {
        match self {
            Self::Native(reader) => reader.open_revision_view(revision).map(Some),
            Self::Codec(_) => Ok(None),
        }
    }

    /// An exclusive serial read session over this source.
    fn read_session_with_head<'a>(
        &'a self,
        geometry: &'a ImportGeometry,
        head: ImportSourceRevision,
    ) -> ImportReadSession<'a> {
        match self {
            Self::Native(reader) => {
                ImportReadSession::Native(NativeSourceReadSession::with_head_source(reader, head))
            }
            Self::Codec(source) => {
                ImportReadSession::Codec(CodecReadSession::new(source, geometry))
            }
        }
    }

    /// The crypto slots of the native source chain; a codec has none.
    fn chain(&self) -> Option<Arc<NativeSourceChain>> {
        match self {
            Self::Native(reader) => Some(Arc::clone(&reader.chain)),
            Self::Codec(_) => None,
        }
    }

    /// Publish one loaded native source chain layer; a codec has no chain.
    fn publish_source_cryptor(
        &self,
        index: usize,
        cryptor: rustyrbd::luks::Cryptor,
    ) -> Result<(), c_int> {
        match self {
            Self::Native(reader) => {
                let slot = reader.chain.slot(index).ok_or(-libc::EIO)?;
                crate::image_api::publish_read_only_cryptor(slot, cryptor)
            }
            Self::Codec(_) => Err(-libc::EOPNOTSUPP),
        }
    }
}

/// The destination snapshot sizes keyed by source snapshot id.
fn destination_snapshot_sizes(
    contexts: &mut RadosContextPair,
    image_id: &[u8],
    snap_seqs: &[(u64, u64)],
) -> Result<Vec<(u64, u64)>, c_int> {
    if snap_seqs.is_empty() {
        return Ok(Vec::new());
    }
    let mut metadata = contexts.duplicate_metadata_pair().map_err(context_errno)?;
    let observed = metadata
        .observe_read_only_head_by_id_allocated(image_id.to_vec())
        .map_err(head_errno)?;
    let mut sizes = Vec::new();
    sizes
        .try_reserve_exact(snap_seqs.len())
        .map_err(|_| -libc::ENOMEM)?;
    for (source_id, destination_id) in snap_seqs {
        let snapshot = metadata
            .observe_snapshot_allocated(&observed.head, image_id, *destination_id)
            .map_err(snapshot_errno)?;
        sizes.push((*source_id, snapshot.info().image_size));
    }
    Ok(sizes)
}

/// Adopt the handle's existing chain or create one sized to this reader's
/// opened parent layers, then alias it into the reader's own handle.
fn shared_chain(
    chain: Option<Arc<NativeSourceChain>>,
    handle: &mut crate::image_api::ImageHandle,
) -> Arc<NativeSourceChain> {
    let chain = chain.unwrap_or_else(|| Arc::new(NativeSourceChain::new(handle.chain_positions())));
    handle.inherit_chain(&chain);
    chain
}

/// An exclusive, serial reader cache used only during migration execution.
/// Shared C read/AIO handles instead own a single immutable ImportView.
pub(crate) struct NativeSourceReadSession<'a> {
    reader: &'a NativeSourceReader,
    head_source: ImportSourceRevision,
    head_view: Option<Box<crate::image_api::ImageHandle>>,
    snapshot_views: BTreeMap<u64, Box<crate::image_api::ImageHandle>>,
}

impl<'a> NativeSourceReadSession<'a> {
    fn with_head_source(reader: &'a NativeSourceReader, head_source: ImportSourceRevision) -> Self {
        Self {
            reader,
            head_source,
            head_view: None,
            snapshot_views: BTreeMap::new(),
        }
    }

    pub(crate) fn read_revision(
        &mut self,
        source_revision: u64,
        offset: u64,
        output: &mut [u8],
    ) -> Result<(), c_int> {
        let source_snapshot_id = match source_revision {
            opwire::NOSNAP => match self.head_source {
                ImportSourceRevision::Head => None,
                ImportSourceRevision::Selected => selected_source_snapshot(self.reader.snapshot_id),
                ImportSourceRevision::Snapshot(id) => Some(id),
            },
            id if id < opwire::NOSNAP => Some(id),
            _ => return Err(-libc::EINVAL),
        };
        let source_size = self.reader.revision_size(source_snapshot_id)?;
        // DATA offsets: clip at the source's DATA size (raw minus its loaded
        // data offset).
        let raw = offset
            .checked_add(self.reader.source_data_offset())
            .ok_or(-libc::EOVERFLOW)?;
        let readable = source_size.saturating_sub(raw).min(output.len() as u64) as usize;
        if readable == 0 {
            output.fill(0);
            return Ok(());
        }
        let read_status = if source_snapshot_id == Some(self.reader.snapshot_id) {
            unsafe {
                read_native_source_handle(
                    &self.reader.handle,
                    offset,
                    readable,
                    output.as_mut_ptr().cast(),
                )
            }
        } else if let Some(id) = source_snapshot_id {
            if !self.snapshot_views.contains_key(&id) {
                let handle = self
                    .reader
                    .open_revision_view(ImportSourceRevision::Snapshot(id))?;
                self.snapshot_views.insert(id, handle);
            }
            let handle = self.snapshot_views.get(&id).ok_or(-libc::EIO)?;
            unsafe {
                read_native_source_handle(handle, offset, readable, output.as_mut_ptr().cast())
            }
        } else {
            if self.head_view.is_none() {
                self.head_view = Some(self.reader.open_revision_view(ImportSourceRevision::Head)?);
            }
            let handle = self.head_view.as_deref().ok_or(-libc::EIO)?;
            unsafe {
                read_native_source_handle(handle, offset, readable, output.as_mut_ptr().cast())
            }
        };
        read_status?;
        if readable < output.len() {
            output[readable..].fill(0);
        }
        Ok(())
    }
}

/// One serial read session over an opened import source, dispatching on the
/// format that was fixed at open.
pub(crate) enum ImportReadSession<'a> {
    Native(NativeSourceReadSession<'a>),
    Codec(CodecReadSession<'a>),
}

impl ImportReadSession<'_> {
    /// Read one source revision (`opwire::NOSNAP` for HEAD) at a logical
    /// offset, zero-filling past the revision size.
    pub(crate) fn read_revision(
        &mut self,
        source_revision: u64,
        offset: u64,
        output: &mut [u8],
    ) -> Result<(), c_int> {
        match self {
            Self::Native(session) => session.read_revision(source_revision, offset, output),
            Self::Codec(session) => session.read_revision(source_revision, offset, output),
        }
    }
}

unsafe fn read_native_source_handle(
    handle: &crate::image_api::ImageHandle,
    offset: u64,
    length: usize,
    buffer: *mut c_char,
) -> Result<(), c_int> {
    let result = unsafe {
        crate::image_api::rbd_read(
            (handle as *const crate::image_api::ImageHandle)
                .cast_mut()
                .cast(),
            offset,
            length,
            buffer,
        )
    };
    if result < 0 {
        Err(result as c_int)
    } else if result as usize != length {
        Err(-libc::EIO)
    } else {
        Ok(())
    }
}

fn resolve_native_import_revision(
    state: u8,
    snap_seqs: &[(u64, u64)],
    destination_snapshot_id: Option<u64>,
) -> Result<ImportSourceRevision, c_int> {
    if let Some(destination_id) = destination_snapshot_id {
        if let Some(source_id) = snap_seqs
            .iter()
            .find_map(|(source, destination)| (*destination == destination_id).then_some(*source))
        {
            return Ok(ImportSourceRevision::Snapshot(source_id));
        }
        let highest_imported = snap_seqs
            .iter()
            .map(|(_, destination)| *destination)
            .max()
            .unwrap_or(0);
        if destination_id > highest_imported
            && matches!(
                state,
                MIGRATION_STATE_PREPARING | MIGRATION_STATE_PREPARED | MIGRATION_STATE_EXECUTING
            )
        {
            // A newly created local snapshot has not yet received its runtime
            // source-HEAD mapping. It reads the configured selected source
            // view until execute has materialized its physical revision.
            return Ok(ImportSourceRevision::Selected);
        }
        return Err(-libc::ENOENT);
    }
    if matches!(
        state,
        MIGRATION_STATE_PREPARED | MIGRATION_STATE_PREPARING | MIGRATION_STATE_EXECUTING
    ) {
        Ok(ImportSourceRevision::Selected)
    } else {
        Ok(ImportSourceRevision::Head)
    }
}

pub(crate) fn native_import_view_for_image(
    contexts: &RadosContextPair,
    image_id: &[u8],
    features: u64,
    chain: Option<Arc<NativeSourceChain>>,
) -> Result<Option<Box<ImportView>>, c_int> {
    native_import_view_for_selector(contexts, image_id, features, None, chain)
}

pub(crate) fn native_import_view_for_destination_snapshot(
    contexts: &RadosContextPair,
    image_id: &[u8],
    features: u64,
    destination_snapshot_id: u64,
    chain: Option<Arc<NativeSourceChain>>,
) -> Result<Option<Box<ImportView>>, c_int> {
    native_import_view_for_selector(
        contexts,
        image_id,
        features,
        Some(destination_snapshot_id),
        chain,
    )
}

fn native_import_view_for_selector(
    contexts: &RadosContextPair,
    image_id: &[u8],
    features: u64,
    destination_snapshot_id: Option<u64>,
    chain: Option<Arc<NativeSourceChain>>,
) -> Result<Option<Box<ImportView>>, c_int> {
    if features & FEATURE_MIGRATING == 0 {
        return Ok(None);
    }
    let mut spec_contexts = contexts.duplicate_metadata_pair().map_err(context_errno)?;
    let Some(spec) = read_migration_spec(&mut spec_contexts, &ImageRef::by_id(image_id))? else {
        return Ok(None);
    };
    if !import_view_serves_reads(spec.header_type, spec.state) {
        return Ok(None);
    }
    let source = if spec.pool_id == -1 && !spec.source_spec.is_empty() {
        // A read-only view tolerates a source that no longer matches the
        // prepared size: reads are clipped to the prepared geometry. Only
        // the copy paths insist on the exact size.
        ImportSource::open_persisted(&spec_contexts, &spec.source_spec, chain, None)?
    } else if spec.pool_id >= 0 && spec.source_spec.is_empty() {
        ImportSource::Native(NativeSourceReader::open_ordinary(
            &spec_contexts,
            &spec,
            image_id,
            chain,
        )?)
    } else {
        return Err(-libc::EIO);
    };
    let (image_name, source_id) = source.identity();
    if !spec.names_source(image_name, source_id) {
        return Err(-libc::ESTALE);
    }
    let source_ids: Vec<u64> = spec.snap_seqs.iter().map(|(source, _)| *source).collect();
    let current_ids: Vec<u64> = source
        .snapshots()
        .iter()
        .map(|snapshot| snapshot.id)
        .collect();
    if source_ids != current_ids {
        return Err(-libc::ESTALE);
    }
    let geometry = source.geometry(&mut spec_contexts, image_id, spec.overlap, &spec.snap_seqs)?;
    let backing = ImportBacking {
        snap_seqs: spec.snap_seqs,
        state: spec.state,
        source_image_name: image_name.to_vec(),
        source_image_id: source_id.to_vec(),
        geometry,
    };
    let revision =
        resolve_native_import_revision(backing.state, &backing.snap_seqs, destination_snapshot_id)?;
    backing.open_revision(contexts, source, revision).map(Some)
}

/// Whether a destination record installs the source fallback for reads: a
/// DST record before EXECUTED. Execute has materialized every mapped source
/// revision locally, and commit removes the record, so neither the
/// destination nor a clone child reading through it needs the source then.
fn import_view_serves_reads(header_type: u8, state: u8) -> bool {
    header_type == MIGRATION_HEADER_TYPE_DST
        && matches!(
            state,
            MIGRATION_STATE_PREPARING | MIGRATION_STATE_PREPARED | MIGRATION_STATE_EXECUTING
        )
}

/// Whether an import `source_spec` describes a native RBD source.
fn is_native_import_source(source_spec: &[u8]) -> Result<bool, c_int> {
    crate::migration_import::import_spec_is_native(source_spec)
}

/// Whether a migration spec is a live destination: the parent getters report
/// the source's parent and `rbd_get_overlap` computes the live overlap.
#[cfg(feature = "experimental-write")]
pub(crate) fn is_live_migration_destination(spec: &MigrationSpec) -> bool {
    spec.header_type == MIGRATION_HEADER_TYPE_DST
        && matches!(
            spec.state,
            MIGRATION_STATE_PREPARED | MIGRATION_STATE_EXECUTING | MIGRATION_STATE_ABORTING
        )
}

/// The migration source's coherent head observation, read at the source HEAD.
#[cfg(feature = "experimental-write")]
struct MigrationSourceHead {
    parent: Option<rustyrbd::ParentSpec>,
    parent_overlap: Option<u64>,
    head_size: u64,
}

/// Observe the migration source's head for a live destination. A non-native
/// import source is a placeholder without a native head and yields `-ENOENT`.
#[cfg(feature = "experimental-write")]
fn observe_migration_source_head(
    destination: &crate::image_api::ImageHandle,
    spec: &MigrationSpec,
) -> Result<MigrationSourceHead, c_int> {
    if spec.pool_id >= 0 && spec.source_spec.is_empty() {
        let mut contexts = destination
            .contexts()
            .for_pool_namespace(spec.pool_id, &spec.pool_namespace)
            .map_err(context_errno)?;
        // A format-1 source has no image ID and no parent: the head is read
        // from `<name>.rbd` with the old-format layout.
        if spec.image_id.is_empty() {
            let legacy = contexts
                .observe_legacy_head(&spec.image_name)
                .map_err(crate::image_api::legacy_errno)?;
            return Ok(MigrationSourceHead {
                parent: None,
                parent_overlap: None,
                head_size: legacy.head.header().size,
            });
        }
        let observed = contexts
            .observe_read_only_head_by_id_allocated(spec.image_id.clone())
            .map_err(head_errno)?;
        Ok(MigrationSourceHead {
            parent: observed.head.parent().cloned(),
            parent_overlap: observed.head.parent_overlap(),
            head_size: observed.head.header().size,
        })
    } else if spec.pool_id == -1 && !spec.source_spec.is_empty() {
        if !is_native_import_source(&spec.source_spec)? {
            // A codec source has no RBD head or parent; its persisted overlap
            // is the source HEAD size and it never contributes a parent.
            return Ok(MigrationSourceHead {
                parent: None,
                parent_overlap: None,
                head_size: spec.overlap,
            });
        }
        let native_spec = parse_native_import_spec(&spec.source_spec)?;
        observe_native_source_head(destination.contexts(), &native_spec)
    } else {
        Err(-libc::EINVAL)
    }
}

/// Connect to a native import source in the same cluster or a foreign one,
/// returning owned metadata/data contexts for the source pool and namespace and
/// the foreign-cluster `Remote` that must stay alive while they are in use.
#[cfg(feature = "experimental-write")]
fn connect_native_source(
    local: &RadosContextPair,
    spec: &NativeImportSpec,
) -> Result<(RadosContextPair, Option<Remote>), c_int> {
    if spec.cluster_name.is_none() && spec.mon_host.is_none() {
        let pool_id = match &spec.pool {
            NativePool::Name(name) => local.pool_id(name.as_bytes()).map_err(context_errno)?,
            NativePool::Id(id) => *id,
        };
        let contexts = local
            .for_pool_namespace(pool_id, spec.pool_namespace.as_bytes())
            .map_err(context_errno)?;
        return Ok((contexts, None));
    }
    let mut key = spec.key.clone();
    if let Some(config_key) = key
        .as_deref()
        .and_then(|key| key.strip_prefix("config-key://"))
    {
        if config_key.is_empty() {
            return Err(-libc::EINVAL);
        }
        let command = unsafe { MonCommand::from_ioctx(local.metadata_handle()) }?;
        key = Some(
            String::from_utf8(command.config_key_get(config_key)?).map_err(|_| -libc::EINVAL)?,
        );
    }
    let mut remote = Remote::connect_native(
        spec.cluster_name.as_deref(),
        spec.client_name.as_deref().unwrap_or("client.admin"),
        spec.mon_host.as_deref(),
        key.as_deref(),
    )?;
    match &spec.pool {
        NativePool::Name(name) => {
            let name = CString::new(name.as_bytes()).map_err(|_| -libc::EINVAL)?;
            remote.open_pool(&name)?;
        }
        NativePool::Id(id) => remote.open_pool_id(*id)?,
    }
    let base = unsafe { RadosContextPair::duplicate_from(remote.io) }.map_err(context_errno)?;
    let pool_id = base.metadata_location().0;
    let contexts = base
        .for_pool_namespace(pool_id, spec.pool_namespace.as_bytes())
        .map_err(context_errno)?;
    Ok((contexts, Some(remote)))
}

/// The source image ID: the pinned `spec.image_id`, or the directory name
/// resolved through the source pool when only the name is known.
#[cfg(feature = "experimental-write")]
fn native_source_image_id(
    contexts: &mut RadosContextPair,
    spec: &NativeImportSpec,
) -> Result<Vec<u8>, c_int> {
    if let Some(image_id) = &spec.image_id {
        Ok(image_id.as_bytes().to_vec())
    } else {
        Ok(contexts
            .observe_image_id(spec.image_name.as_bytes())
            .map_err(read_errno)?
            .value)
    }
}

/// Observe a native import source's head, in the same cluster or a foreign one.
#[cfg(feature = "experimental-write")]
fn observe_native_source_head(
    local: &RadosContextPair,
    spec: &NativeImportSpec,
) -> Result<MigrationSourceHead, c_int> {
    let (mut contexts, remote) = connect_native_source(local, spec)?;
    let observed = observe_native_source_head_contexts(&mut contexts, spec);
    // The contexts borrow the remote cluster connection: release them first.
    drop(contexts);
    drop(remote);
    observed
}

#[cfg(feature = "experimental-write")]
fn observe_native_source_head_contexts(
    contexts: &mut RadosContextPair,
    spec: &NativeImportSpec,
) -> Result<MigrationSourceHead, c_int> {
    let image_id = native_source_image_id(contexts, spec)?;
    let observed = contexts
        .observe_read_only_head_by_id_allocated(image_id)
        .map_err(head_errno)?;
    Ok(MigrationSourceHead {
        parent: observed.head.parent().cloned(),
        parent_overlap: observed.head.parent_overlap(),
        head_size: observed.head.header().size,
    })
}

/// The destination snapshot IDs the migration mapped to a source version: every
/// `snap_seqs` destination ID plus the earliest post-prepare local snapshot
/// (the runtime NOSNAP mapping).
#[cfg(feature = "experimental-write")]
fn mapped_destination_ids(
    spec: &MigrationSpec,
    snap_context: &rustyrbd::ImageSnapContext,
) -> std::collections::HashSet<u64> {
    let mut mapped: std::collections::HashSet<u64> = spec
        .snap_seqs
        .iter()
        .map(|(_, destination_id)| *destination_id)
        .filter(|id| *id < opwire::NOSNAP)
        .collect();
    if let Some(earliest) = snap_context.ids.last() {
        mapped.insert(*earliest);
    }
    mapped
}

/// The raw live overlap of one selected view of a live destination, before the
/// source-HEAD-size reduction. `selected_id` is `None` for the head.
#[cfg(feature = "experimental-write")]
fn live_migration_raw_overlap(
    destination: &crate::image_api::ImageHandle,
    spec: &MigrationSpec,
    selected_id: Option<u64>,
) -> Result<u64, c_int> {
    let head = &destination.observed().head;
    let size = head.header().size;
    let mut run = size.min(spec.overlap);
    let snap_context = head.snap_context();
    if let Some(id) = selected_id
        && !snap_context.ids.contains(&id)
    {
        // The selected snapshot is gone.
        return Err(-libc::ENOENT);
    }
    let mapped = mapped_destination_ids(spec, snap_context);
    let mut contexts = destination
        .contexts()
        .duplicate_metadata_pair()
        .map_err(context_errno)?;
    for &id in &snap_context.ids {
        if selected_id == Some(id) {
            let size = snapshot_image_size(&mut contexts, destination, id)?;
            return if mapped.contains(&id) {
                Ok(size)
            } else {
                Ok(run.min(size))
            };
        }
        if !mapped.contains(&id) {
            run = run.min(snapshot_image_size(&mut contexts, destination, id)?);
        }
    }
    Ok(run.min(size))
}

#[cfg(feature = "experimental-write")]
fn snapshot_image_size(
    contexts: &mut RadosContextPair,
    destination: &crate::image_api::ImageHandle,
    id: u64,
) -> Result<u64, c_int> {
    Ok(contexts
        .observe_snapshot_info_allocated(&destination.observed().image_id, id)
        .map_err(read_errno)?
        .value
        .image_size)
}

/// The live `rbd_get_overlap` value of a live destination's selected view: the
/// raw overlap reduced by the source HEAD's DATA-area size. A non-native import
/// source has no native head and yields `-ENOENT`.
#[cfg(feature = "experimental-write")]
pub(crate) fn live_migration_overlap(
    destination: &crate::image_api::ImageHandle,
    spec: &MigrationSpec,
    selected_id: Option<u64>,
) -> Result<u64, c_int> {
    let raw = live_migration_raw_overlap(destination, spec, selected_id)?;
    if raw == 0 {
        return Ok(0);
    }
    let source = observe_migration_source_head(destination, spec)?;
    Ok(raw.min(source.head_size))
}

/// The migration source's HEAD parent spec of a live destination, if the source
/// head has a parent with a non-zero HEAD overlap. `Ok(None)` means no parent
/// object (`-ENOENT` for the getters).
#[cfg(feature = "experimental-write")]
pub(crate) fn live_migration_parent(
    destination: &crate::image_api::ImageHandle,
    spec: &MigrationSpec,
) -> Result<Option<rustyrbd::ParentSpec>, c_int> {
    let source = observe_migration_source_head(destination, spec)?;
    let Some(parent) = source.parent else {
        return Ok(None);
    };
    if source.parent_overlap.unwrap_or(0) == 0 {
        return Ok(None);
    }
    Ok(Some(parent))
}

/// The `rbd_get_overlap` value of a head: the ordinary header overlap, or the
/// live migration overlap when the head is a live migration destination.
#[cfg(feature = "experimental-write")]
pub(crate) fn migration_overlap(handle: &crate::image_api::ImageHandle) -> Result<u64, c_int> {
    const FEATURE_MIGRATING: u64 = 1 << 9;
    if handle.observed().head.header().features & FEATURE_MIGRATING == 0 {
        return Ok(handle.parent_overlap());
    }
    let mut contexts = handle
        .contexts()
        .duplicate_metadata_pair()
        .map_err(context_errno)?;
    let Some(spec) =
        read_migration_spec(&mut contexts, &ImageRef::by_id(&handle.observed().image_id))?
    else {
        return Ok(handle.parent_overlap());
    };
    if !is_live_migration_destination(&spec) {
        return Ok(handle.parent_overlap());
    }
    live_migration_overlap(handle, &spec, handle.selected_snapshot_id())
}

fn validate_native_source_selection<'a>(
    snapshots: &'a [ImportSourceSnapshot],
    snapshot_id: u64,
    selected_size: u64,
    selector: &NativeSnapshot,
) -> Result<&'a ImportSourceSnapshot, c_int> {
    let selected = snapshots
        .iter()
        .find(|snapshot| snapshot.id == snapshot_id)
        .ok_or(-libc::ESTALE)?;
    if selected.size != selected_size
        || matches!(selector, NativeSnapshot::Name(name) if name.as_bytes() != selected.name.as_slice())
        || matches!(selector, NativeSnapshot::Id(id) if *id != selected.id)
    {
        return Err(-libc::ESTALE);
    }
    Ok(selected)
}

struct PendingNativeSource {
    // Rust drops fields in declaration order: source ioctxs before their
    // optional remote cluster owner.
    contexts: Option<RadosContextPair>,
    remote: Option<Remote>,
}

fn resolve_native_snapshot(
    contexts: &mut RadosContextPair,
    image_id: &[u8],
    head: &rustyrbd::HeadObservation,
    snapshot: &NativeSnapshot,
) -> Result<u64, c_int> {
    if let NativeSnapshot::Id(id) = snapshot {
        let snapshot = contexts
            .observe_snapshot_allocated(head, image_id, *id)
            .map_err(snapshot_errno)?;
        return if snapshot.info().namespace == rustyrbd::SnapshotNamespace::User {
            Ok(*id)
        } else {
            Err(-libc::ENOENT)
        };
    }
    let NativeSnapshot::Name(name) = snapshot else {
        unreachable!()
    };
    for id in &head.snap_context().ids {
        let snapshot = contexts
            .observe_snapshot_allocated(head, image_id, *id)
            .map_err(snapshot_errno)?;
        if snapshot.info().namespace == rustyrbd::SnapshotNamespace::User
            && snapshot.info().name == name.as_bytes()
        {
            return Ok(*id);
        }
    }
    Err(-libc::ENOENT)
}

/// The SRC-record identity rule of a paired execute (ADR 0705 "Identity"):
/// the source's record must be an SRC record naming this destination by pool,
/// namespace and ID. Anything else is `-ESTALE`, never a copy from a stale
/// source.
fn source_record_names_destination(
    record: &MigrationSpec,
    destination_id: &[u8],
    (destination_pool, destination_namespace): (i64, &[u8]),
) -> bool {
    record.header_type == MIGRATION_HEADER_TYPE_SRC
        && record.image_id == destination_id
        && record.pool_id == destination_pool
        && record.pool_namespace.as_slice() == destination_namespace
}

/// The format-1 source reader's snapshot list: the header array is newest
/// first, while the reader lists revisions ascending by ID (the order the
/// format-2 `snap_context` produces). Each revision keeps its own stored size
/// and is USER by construction (spec "Execute source reader", "Snapshot
/// mapping").
fn legacy_source_snapshots(
    snapshots: &[rustyrbd::SnapshotInfo],
) -> Result<Vec<ImportSourceSnapshot>, c_int> {
    let mut revisions: Vec<&rustyrbd::SnapshotInfo> = snapshots.iter().collect();
    revisions.sort_unstable_by_key(|snapshot| snapshot.id);
    let mut result = Vec::new();
    result
        .try_reserve_exact(revisions.len())
        .map_err(|_| -libc::ENOMEM)?;
    result.extend(revisions.into_iter().map(|snapshot| ImportSourceSnapshot {
        id: snapshot.id,
        name: snapshot.name.clone(),
        size: snapshot.image_size,
    }));
    Ok(result)
}

impl NativeSourceReader {
    fn open_ordinary(
        destination: &RadosContextPair,
        spec: &MigrationSpec,
        destination_id: &[u8],
        chain: Option<Arc<NativeSourceChain>>,
    ) -> Result<Self, c_int> {
        let mut contexts = destination
            .for_pool_namespace(spec.pool_id, &spec.pool_namespace)
            .map_err(context_errno)?;
        let (destination_pool, destination_namespace) = destination.metadata_location();
        // A format-1 source has no image ID: the empty `image_id` in the
        // destination record selects the old-format read handle opened by
        // name (spec "Execute source reader"). Its identity is the name.
        if spec.image_id.is_empty() {
            return Self::open_ordinary_legacy(
                contexts,
                spec,
                destination_id,
                (destination_pool, destination_namespace),
                chain,
            );
        }
        let image_id = spec.image_id.clone();
        let image_name = contexts
            .resolve_open_image_name(&image_id)
            .map_err(read_errno)?;
        if image_name != spec.image_name {
            return Err(-libc::ESTALE);
        }
        let source_spec = read_migration_spec(&mut contexts, &ImageRef::by_id(&image_id))?
            .ok_or(-libc::ESTALE)?;
        if !source_record_names_destination(
            &source_spec,
            destination_id,
            (destination_pool, destination_namespace),
        ) {
            return Err(-libc::ESTALE);
        }
        let observed = contexts
            .observe_read_only_head_by_id_allocated(image_id.clone())
            .map_err(head_errno)?;
        let mut snapshots = Vec::new();
        snapshots
            .try_reserve_exact(observed.head.snap_context().ids.len())
            .map_err(|_| -libc::ENOMEM)?;
        for id in observed.head.snap_context().ids.iter().rev() {
            let snapshot = contexts
                .observe_snapshot_allocated(&observed.head, &image_id, *id)
                .map_err(snapshot_errno)?;
            if snapshot.info().namespace != rustyrbd::SnapshotNamespace::User {
                return Err(-libc::EBUSY);
            }
            snapshots.push(ImportSourceSnapshot {
                id: *id,
                name: snapshot.info().name.clone(),
                size: snapshot.info().image_size,
            });
        }
        let head_size = observed.head.header().size;
        let mut handle = open_read_only_with_pair(contexts, &image_id, true, None)?;
        let chain = shared_chain(chain, &mut handle);
        Ok(Self {
            handle,
            chain,
            pool_id: spec.pool_id,
            pool_namespace: spec.pool_namespace.clone(),
            image_name,
            image_id,
            format: ImageFormat::V2,
            snapshot_id: opwire::NOSNAP,
            selected_size: head_size,
            head_size,
            snapshots,
            _remote: None,
        })
    }

    /// The format-1 branch of [`Self::open_ordinary`]: a read-only handle
    /// opened by name with the old-format flag, the legacy layout (order and
    /// block prefix from the header, 12-hex object names, data ioctx =
    /// metadata ioctx) and the snapshots from the header's `snap_list`.
    fn open_ordinary_legacy(
        mut contexts: RadosContextPair,
        spec: &MigrationSpec,
        destination_id: &[u8],
        destination: (i64, &[u8]),
        chain: Option<Arc<NativeSourceChain>>,
    ) -> Result<Self, c_int> {
        let image = ImageRef {
            format: ImageFormat::V1,
            pool_id: spec.pool_id,
            namespace: spec.pool_namespace.clone(),
            name: spec.image_name.clone(),
            id: Vec::new(),
        };
        // Own re-verifies the SRC record before the first copy (ADR 0705
        // identity rule): the record must name this destination; the recorded
        // HEAD size is checked against the observed geometry by the caller.
        let source_spec = read_migration_spec(&mut contexts, &image)?.ok_or(-libc::ESTALE)?;
        if !source_record_names_destination(&source_spec, destination_id, destination) {
            return Err(-libc::ESTALE);
        }
        let legacy = contexts
            .observe_legacy_head(&image.name)
            .map_err(crate::image_api::legacy_errno)?;
        let head_size = legacy.head.header().size;
        let snapshots = legacy_source_snapshots(&legacy.snapshots)?;
        let mut handle = crate::image_api::open_read_only_legacy(contexts, &image.name, None)?;
        let chain = shared_chain(chain, &mut handle);
        Ok(Self {
            handle,
            chain,
            pool_id: spec.pool_id,
            pool_namespace: spec.pool_namespace.clone(),
            image_name: image.name,
            image_id: Vec::new(),
            format: ImageFormat::V1,
            snapshot_id: opwire::NOSNAP,
            selected_size: head_size,
            head_size,
            snapshots,
            _remote: None,
        })
    }

    fn open(
        local: &RadosContextPair,
        spec: &NativeImportSpec,
        chain: Option<Arc<NativeSourceChain>>,
    ) -> Result<Self, c_int> {
        let (contexts, remote) = connect_native_source(local, spec)?;
        Self::open_contexts(contexts, spec, remote, chain)
    }

    fn open_contexts(
        contexts: RadosContextPair,
        spec: &NativeImportSpec,
        remote: Option<Remote>,
        chain: Option<Arc<NativeSourceChain>>,
    ) -> Result<Self, c_int> {
        let mut pending = PendingNativeSource {
            contexts: Some(contexts),
            remote,
        };
        let contexts = pending.contexts.as_mut().expect("live native source");
        let pool_id = contexts.metadata_location().0;
        let image_id = native_source_image_id(contexts, spec)?;
        let observed = contexts
            .observe_read_only_head_by_id_allocated(image_id.clone())
            .map_err(head_errno)?;
        let image_name = contexts.observe_image_name(&image_id).map_err(read_errno)?;
        let mut snapshots = Vec::new();
        snapshots
            .try_reserve_exact(observed.head.snap_context().ids.len())
            .map_err(|_| -libc::ENOMEM)?;
        for id in observed.head.snap_context().ids.iter().rev() {
            let snapshot = contexts
                .observe_snapshot_allocated(&observed.head, &image_id, *id)
                .map_err(snapshot_errno)?;
            if snapshot.info().namespace == rustyrbd::SnapshotNamespace::User {
                snapshots.push(ImportSourceSnapshot {
                    id: *id,
                    name: snapshot.info().name.clone(),
                    size: snapshot.info().image_size,
                });
            }
        }
        let snapshot_id =
            resolve_native_snapshot(&mut *contexts, &image_id, &observed.head, &spec.snapshot)?;
        let selected_size = contexts
            .observe_snapshot_allocated(&observed.head, &image_id, snapshot_id)
            .map_err(snapshot_errno)?
            .info()
            .image_size;
        let head_size = observed.head.header().size;
        let mut handle = crate::image_api::open_read_only_by_snapshot_id(
            pending.contexts.take().expect("live native source"),
            &image_id,
            snapshot_id,
        )?;
        let chain = shared_chain(chain, &mut handle);
        Ok(Self {
            handle,
            chain,
            _remote: pending.remote.take(),
            pool_id,
            pool_namespace: spec.pool_namespace.as_bytes().to_vec(),
            image_name: image_name.value,
            image_id,
            format: ImageFormat::V2,
            snapshot_id,
            selected_size,
            head_size,
            snapshots,
        })
    }
}

fn normalized_native_import_spec(
    spec: &NativeImportSpec,
    pool_id: i64,
    image_name: &[u8],
    image_id: &[u8],
    snapshot_id: u64,
) -> Result<Vec<u8>, c_int> {
    let image_name = String::from_utf8(image_name.to_vec()).map_err(|_| -libc::EBADMSG)?;
    let image_id = String::from_utf8(image_id.to_vec()).map_err(|_| -libc::EBADMSG)?;
    let mut normalized = serde_json::Map::new();
    normalized.insert(
        "type".to_owned(),
        serde_json::Value::String("native".to_owned()),
    );
    normalized.insert(
        "image_name".to_owned(),
        serde_json::Value::String(image_name),
    );
    normalized.insert("image_id".to_owned(), serde_json::Value::String(image_id));
    normalized.insert(
        "pool_id".to_owned(),
        serde_json::Value::Number(pool_id.into()),
    );
    normalized.insert(
        "pool_namespace".to_owned(),
        serde_json::Value::String(spec.pool_namespace.clone()),
    );
    normalized.insert(
        "snap_id".to_owned(),
        serde_json::Value::Number(snapshot_id.into()),
    );
    for (key, value) in [
        ("cluster_name", &spec.cluster_name),
        ("client_name", &spec.client_name),
        ("mon_host", &spec.mon_host),
        ("key", &spec.key),
    ] {
        if let Some(value) = value {
            normalized.insert(key.to_owned(), serde_json::Value::String(value.clone()));
        }
    }
    serde_json::to_vec(&serde_json::Value::Object(normalized)).map_err(|_| -libc::EINVAL)
}

fn stage_import_snapshots(
    contexts: &mut RadosContextPair,
    image_name: &CStr,
    snapshots: &[ImportSourceSnapshot],
    head_size: u64,
) -> Result<Vec<(u64, u64)>, c_int> {
    let mut snap_seqs = Vec::new();
    snap_seqs
        .try_reserve_exact(snapshots.len())
        .map_err(|_| -libc::ENOMEM)?;
    let write_contexts = contexts.duplicate_metadata_pair().map_err(context_errno)?;
    let mut writer = crate::FlatImageWriter::open_by_name(write_contexts, image_name.to_bytes())
        .map_err(crate::flat_writer::OpenRefusal::errno)?;
    let mut status = 0;
    for snapshot in snapshots {
        match writer.stage_migration_resize(snapshot.size) {
            Ok(()) => {}
            Err(error) => {
                status = error;
                break;
            }
        }
        match writer.stage_migration_snapshot(&snapshot.name) {
            Ok(destination_id) => snap_seqs.push((snapshot.id, destination_id)),
            Err(error) => {
                status = error;
                break;
            }
        }
    }
    if status == 0
        && let Err(error) = writer.stage_migration_resize(head_size)
    {
        status = error;
    }
    let close_status = writer.close();
    if status != 0 {
        return Err(status);
    }
    if close_status != 0 {
        return Err(close_status);
    }
    Ok(snap_seqs)
}

fn option_number(opts: &BTreeMap<c_int, Value>, key: c_int) -> Option<u64> {
    opts.get(&key).and_then(|value| match value {
        Value::Number(value) => Some(*value),
        _ => None,
    })
}

// Reject an unrepresentable order before any shift or destination mutation.
fn migration_object_order(order: Option<u64>, source: u8) -> Result<(u8, u64), c_int> {
    let order = match order {
        Some(value) => u8::try_from(value).map_err(|_| -libc::EINVAL)?,
        None => source,
    };
    let size = 1u64.checked_shl(u32::from(order)).ok_or(-libc::EINVAL)?;
    Ok((order, size))
}

/// Map one pinned `MigrationState` (0–5) to the C status enum; anything else
/// is `UNKNOWN`.
fn c_state(cls_state: u8) -> i32 {
    match cls_state {
        0 => STATE_ERROR,
        1 => STATE_PREPARING,
        2 => STATE_PREPARED,
        3 => STATE_EXECUTING,
        4 => STATE_EXECUTED,
        5 => STATE_ABORTING,
        _ => STATE_UNKNOWN,
    }
}

/// The header object a migration record call addresses: `rbd_header.<id>` for
/// a format-2 image and `<name>.rbd` for a format-1 one, from the one ref
/// helper ([`ImageRef::header_object_name`]).
fn migration_record_object(image: &ImageRef) -> Result<CString, c_int> {
    CString::new(image.header_object_name()).map_err(|_| -libc::EINVAL)
}

/// Read the image's migration spec. A missing spec (not migrating) is
/// `Ok(None)`.
///
/// The record lives on the image header object, so a format-1 image reads it
/// from `<name>.rbd`. The marker-without-record rule (V1-1/D2) is implemented
/// once in [`RadosContextPair::read_migration_record`].
pub(crate) fn read_migration_spec(
    contexts: &mut RadosContextPair,
    image: &ImageRef,
) -> Result<Option<MigrationSpec>, c_int> {
    match contexts.read_migration_record(image)? {
        Some(reply) => dec_migration_spec(&reply).map(Some),
        None => Ok(None),
    }
}

/// The terminal endpoint one C entry point resolves (spec "Terminal endpoint
/// resolution" steps 3/5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TerminalEndpoint {
    /// `rbd_migration_status`.
    Status,
    /// `rbd_migration_execute`.
    Execute,
    /// `rbd_migration_commit`.
    Commit,
    /// `rbd_migration_abort`.
    Abort,
    /// The operator recovery of the R9 state (spec R9a, OQ 177): abort-shaped
    /// endpoint resolution plus the preconditions of `plan_recover`.
    Recover,
}

/// One endpoint whose header object exists, with its record read or
/// intentionally left absent (an ordinary header).
fn endpoint_with_header<S: MigrationStoreRead>(
    store: &mut S,
    image: &ImageRef,
    features: u64,
    record: Option<MigrationRecord>,
) -> Result<Endpoint, i32> {
    // A format-1 image has no `rbd_id.<name>` object and no directory omap
    // entry: its identity is its header object. A same-name format-2 image
    // owns both, so neither is evidence about the format-1 one.
    let (name_mapping, identity_present) = if image.is_v1() {
        (NameMapping::Absent, false)
    } else {
        let name_mapping = match store.directory_get(&image.name)? {
            Some(id) if id == image.id => NameMapping::SelfId,
            Some(id) => NameMapping::OtherId(id),
            None => NameMapping::Absent,
        };
        let identity_present =
            store.id_object_present(image)? || name_mapping != NameMapping::Absent;
        (name_mapping, identity_present)
    };
    let snapshots = store.snapshots(image)?;
    let snapshot_set = if snapshots.is_empty() {
        SnapshotSet::None
    } else if snapshots.iter().any(|snapshot| !snapshot.user) {
        SnapshotSet::ContainsNonUser
    } else {
        SnapshotSet::UserOnly
    };
    Ok(Endpoint {
        image: image.clone(),
        header_present: true,
        record,
        name_mapping,
        // A format-2 endpoint's name lives in the directory omap; only a
        // format-1 source is observed in the TMAP (B10/D2).
        name_listed: if image.is_v1() {
            store.name_listed(image)?
        } else {
            false
        },
        identity_present,
        snapshots: snapshot_set,
        boundary_present: false,
        mirror: store.mirror_state(image)?,
        journaling: features & FEATURE_JOURNALING != 0,
    })
}

/// The peer endpoint opened ignoring migration (step 4): a missing peer
/// header is `-ENOENT`, a header that is not migrating is `-EINVAL`.
///
/// `resume_ordinary` is the format-1 commit resume (D4/V1-6): a named
/// format-1 source with an EXECUTED record treats its ordinary destination as
/// the K1-completed peer. A format-2 source keeps stock's `-EINVAL` (R2).
fn open_migrating_peer<S: MigrationStoreRead>(
    store: &mut S,
    image: &ImageRef,
    resume_ordinary: bool,
) -> Result<Endpoint, i32> {
    if !store.header_present(image)? {
        return Err(-libc::ENOENT);
    }
    if image.is_v1() {
        // A format-1 header carries no feature mask and no MIGRATING bit: the
        // migration marker selects the record, and a header without one is
        // not migrating.
        let record = store.read_record(image)?.ok_or(-libc::EINVAL)?;
        return endpoint_with_header(store, image, 0, Some(record));
    }
    let features = store.image_features(image)?;
    if features & FEATURE_MIGRATING == 0 {
        if resume_ordinary {
            return endpoint_identity_only(store, image);
        }
        return Err(-libc::EINVAL);
    }
    let record = store.read_record(image)?.ok_or(-libc::EINVAL)?;
    endpoint_with_header(store, image, features, Some(record))
}

/// The destination of an abort (step 4): the header may be gone (B9 and
/// later). When it exists, its record is read for the planner, but no
/// migration-loaded open happens, so an ABORTING destination is not refused
/// here (that refusal belongs to the ordinary reopens of commit/status/
/// execute, step 3).
fn endpoint_identity_only<S: MigrationStoreRead>(
    store: &mut S,
    image: &ImageRef,
) -> Result<Endpoint, i32> {
    if !store.header_present(image)? {
        return Ok(Endpoint::absent(image.clone()));
    }
    let features = store.image_features(image)?;
    let record = if features & FEATURE_MIGRATING != 0 {
        store.read_record(image)?
    } else {
        None
    };
    endpoint_with_header(store, image, features, record)
}

/// The post-K3 state (R6): the name is found only in MIGRATION trash and the
/// header object is gone. It resolves to [`Invocation::TrashOnlyName`] and
/// never to a null handle; the entry is carried for the planner's K4 cleanup.
fn trash_only_observation<S: MigrationStoreRead>(
    store: &mut S,
    pool_id: i64,
    first: ImageRef,
) -> Result<Observation, i32> {
    let identity_present = store.id_object_present(&first)?;
    let trash = store
        .trash_list()?
        .into_iter()
        .find(|entry| entry.source == TRASH_SOURCE_MIGRATION && entry.id == first.id);
    let mut source = Endpoint::absent(first);
    source.identity_present = identity_present;
    Ok(Observation {
        invocation: Invocation::TrashOnlyName,
        source,
        destination: Endpoint::absent(ImageRef::default()),
        trash,
        group: GroupState::None,
        source_pool_mode: store.pool_mirror_mode(pool_id)?,
        destination_pool_mode: PoolMode::Disabled,
        children: ChildrenState::None,
        remembered_group: None,
        import: false,
    })
}

/// The record-less state an interrupted prepare leaves (ADR 0705 D2/D8),
/// resolved by the caller's name for abort:
///
/// - D2: the named image's own ID sits in MIGRATION trash without a record: an
///   interrupted Q2, whose repair is restoring the name (stock R10 refuses).
/// - D8: the named identity is the record-less destination of an interrupted
///   Q4/Q5 while the source sits in MIGRATION trash under the same name and
///   still carries its SRC record; the source state (PREPARING) decides
///   between D8 removal and the D4 refusals.
///
/// `features` is `None` when the named header object is absent.
///
/// The abort accepts a source record in PREPARING only (D8: execute and commit
/// never ran). The operator recovery additionally accepts ABORTING (the R9
/// latch) and finds the source by the record's identity when the endpoints
/// have distinct names, so `<image>` may name either one.
fn prepare_partial_observation<S: MigrationStoreRead>(
    store: &mut S,
    pool_id: i64,
    namespace: &[u8],
    first: &ImageRef,
    features: Option<u64>,
    endpoint: TerminalEndpoint,
) -> Result<Option<Observation>, i32> {
    let recover = endpoint == TerminalEndpoint::Recover;
    let entries = store.trash_list()?;
    if entries
        .iter()
        .any(|entry| entry.source == TRASH_SOURCE_MIGRATION && entry.id == first.id)
    {
        let Some(features) = features else {
            return Ok(None);
        };
        let source = endpoint_with_header(store, first, features, None)?;
        return build_observation(
            store,
            pool_id,
            Invocation::SourceName,
            source,
            Endpoint::absent(ImageRef::default()),
        )
        .map(Some);
    }
    let mut entry = entries.iter().find(|entry| {
        entry.source == TRASH_SOURCE_MIGRATION && entry.name == first.name && entry.id != first.id
    });
    if entry.is_none() && recover {
        // Distinct names: the parked source's record names this destination.
        entry = entries.iter().find(|entry| {
            if entry.source != TRASH_SOURCE_MIGRATION || entry.id == first.id {
                return false;
            }
            let candidate = ImageRef {
                format: ImageFormat::V2,
                pool_id,
                namespace: namespace.to_vec(),
                name: entry.name.clone(),
                id: entry.id.clone(),
            };
            store
                .read_record(&candidate)
                .ok()
                .flatten()
                .is_some_and(|record| {
                    record.header_type == HEADER_TYPE_SRC
                        && record.state == rustyrbd::migration_terminal::STATE_ABORTING
                        && record.pool_id == first.pool_id
                        && record.pool_namespace == first.namespace
                        && record.image_id == first.id
                })
        });
    }
    let Some(entry) = entry else {
        return Ok(None);
    };
    let source = ImageRef {
        format: ImageFormat::V2,
        pool_id,
        namespace: namespace.to_vec(),
        name: first.name.clone(),
        id: entry.id.clone(),
    };
    if !store.header_present(&source)? {
        return Ok(None);
    }
    let Some(record) = store.read_record(&source)? else {
        return Ok(None);
    };
    // Only PREPARING proves that execute/commit never ran (D8); ABORTING is
    // the R9 latch, reachable only through the operator recovery (OQ 177). A
    // record-less destination with an EXECUTED source is a commit in progress,
    // so both terminal calls keep refusing it (D4).
    if record.header_type != HEADER_TYPE_SRC
        || (record.state != rustyrbd::migration_terminal::STATE_PREPARING
            && !(recover && record.state == rustyrbd::migration_terminal::STATE_ABORTING))
    {
        return Ok(None);
    }
    let source_features = store.image_features(&source)?;
    let source = endpoint_with_header(store, &source, source_features, Some(record))?;
    let mut destination = match features {
        Some(features) => endpoint_with_header(store, first, features, None)?,
        None => Endpoint::absent(first.clone()),
    };
    destination.identity_present = true;
    destination.name_mapping = NameMapping::SelfId;
    build_observation(
        store,
        pool_id,
        Invocation::DestinationName,
        source,
        destination,
    )
    .map(Some)
}

/// D7: the named image is ordinary (K1 already ran); this pool's MIGRATION
/// trash may still carry the source entry. The pair resumes when the trashed
/// source's record names the ordinary image with state EXECUTED.
///
/// D4 (V1-6): a format-1 source never enters the trash. Its header object
/// survives K1 under the source name, so an SRC record in state EXECUTED that
/// names this ordinary image is the resume proof — never a deletion without
/// it.
fn commit_resume_after_k1<S: MigrationStoreRead>(
    store: &mut S,
    ordinary: &ImageRef,
    ordinary_features: u64,
) -> Result<Option<Observation>, i32> {
    let legacy = ImageRef {
        format: ImageFormat::V1,
        pool_id: ordinary.pool_id,
        namespace: ordinary.namespace.clone(),
        name: ordinary.name.clone(),
        id: Vec::new(),
    };
    if store.header_present(&legacy)?
        && let Some(record) = store.read_record(&legacy)?
        && record.header_type == HEADER_TYPE_SRC
        && record.state == CLS_STATE_EXECUTED
        && record.pool_id == ordinary.pool_id
        && record.pool_namespace == ordinary.namespace
        && record.image_id == ordinary.id
    {
        let source = endpoint_with_header(store, &legacy, 0, Some(record))?;
        let destination = endpoint_with_header(store, ordinary, ordinary_features, None)?;
        return Ok(Some(build_observation(
            store,
            ordinary.pool_id,
            Invocation::SourceName,
            source,
            destination,
        )?));
    }
    let entries = store.trash_list()?;
    for entry in entries
        .into_iter()
        .filter(|entry| entry.source == TRASH_SOURCE_MIGRATION && entry.name == ordinary.name)
    {
        if entry.id == ordinary.id {
            continue;
        }
        let source = ImageRef {
            format: ImageFormat::V2,
            pool_id: ordinary.pool_id,
            namespace: ordinary.namespace.clone(),
            name: entry.name.clone(),
            id: entry.id,
        };
        if !store.header_present(&source)? {
            // The D7 row "K3 header gone": the source image is retired and
            // only its stale MIGRATION entry survives. The planner verifies
            // the entry's identity and reduces the plan to K4, which removes
            // the entry and the residual by-ID objects. The destination is
            // the surviving copy, so no image is deleted here.
            let mut source = Endpoint::absent(source);
            source.identity_present = store.id_object_present(&source.image)?;
            let destination = endpoint_with_header(store, ordinary, ordinary_features, None)?;
            return Ok(Some(build_observation(
                store,
                ordinary.pool_id,
                Invocation::SourceName,
                source,
                destination,
            )?));
        }
        let features = store.image_features(&source)?;
        if features & FEATURE_MIGRATING == 0 {
            continue;
        }
        let Some(record) = store.read_record(&source)? else {
            continue;
        };
        if record.header_type != HEADER_TYPE_SRC || record.state != CLS_STATE_EXECUTED {
            continue;
        }
        if record.pool_id != ordinary.pool_id
            || record.pool_namespace != ordinary.namespace
            || record.image_id != ordinary.id
        {
            continue;
        }
        let source = endpoint_with_header(store, &source, features, Some(record))?;
        let destination = endpoint_with_header(store, ordinary, ordinary_features, None)?;
        return Ok(Some(build_observation(
            store,
            ordinary.pool_id,
            Invocation::SourceName,
            source,
            destination,
        )?));
    }
    Ok(None)
}

/// The durable facts the planner observes beyond the two endpoints: the
/// source's MIGRATION trash entry, group membership, pool mirror modes, the
/// child relink state and the destination boundary snapshot.
fn build_observation<S: MigrationStoreRead>(
    store: &mut S,
    pool_id: i64,
    invocation: Invocation,
    source: Endpoint,
    mut destination: Endpoint,
) -> Result<Observation, i32> {
    let trash = store
        .trash_list()?
        .into_iter()
        .find(|entry| entry.source == TRASH_SOURCE_MIGRATION && entry.id == source.image.id);
    let source_group = if source.header_present {
        store.group_of(&source.image)?
    } else {
        None
    };
    let destination_group = if destination.header_present {
        store.group_of(&destination.image)?
    } else {
        None
    };
    let source_pool_mode = if source.header_present {
        store.pool_mirror_mode(source.image.pool_id)?
    } else {
        store.pool_mirror_mode(pool_id)?
    };
    let destination_pool_mode = if destination.header_present {
        store.pool_mirror_mode(destination.image.pool_id)?
    } else {
        PoolMode::Disabled
    };
    let mut at_source = BTreeSet::new();
    let mut at_destination = BTreeSet::new();
    if source.header_present {
        for snapshot in store.snapshots(&source.image)? {
            for child in store.children_of(&source.image, snapshot.id)? {
                at_source.insert(child);
            }
        }
    }
    if destination.header_present {
        for snapshot in store.snapshots(&destination.image)? {
            for child in store.children_of(&destination.image, snapshot.id)? {
                at_destination.insert(child);
            }
        }
    }
    let children = if at_source.is_empty() && at_destination.is_empty() {
        ChildrenState::None
    } else if at_destination.is_empty() {
        ChildrenState::AtSource
    } else if at_source.is_empty() {
        ChildrenState::AtDestination
    } else {
        ChildrenState::Partial
    };
    // The boundary snapshot: the destination ID mapped from the greatest source
    // snapshot ID in the DESTINATION record's snap_seqs (prepare writes the map
    // into the destination record only; the source record's is empty).
    if let Some(record) = &destination.record
        && let Some(&destination_id) = record
            .snap_seqs
            .keys()
            .max()
            .filter(|source_id| **source_id < opwire::NOSNAP)
            .and_then(|source_id| record.snap_seqs.get(source_id))
        && destination.header_present
    {
        destination.boundary_present = store.snapshot_exists(&destination.image, destination_id)?;
    }
    Ok(Observation {
        invocation,
        source,
        destination,
        trash,
        group: match (source_group, destination_group.clone()) {
            (None, None) => GroupState::None,
            (Some(_), None) => GroupState::Source,
            (None, Some(_)) => GroupState::Destination,
            (Some(a), Some(b)) if a == b => GroupState::Source,
            (Some(_), Some(_)) => GroupState::Other,
        },
        source_pool_mode,
        destination_pool_mode,
        children,
        // B8 removes the destination from the group it was moved into at Q7;
        // B11 restores that identity. Stock keeps it in memory only (R7), so a
        // re-run before B8 re-reads it and a re-run after B8 cannot.
        remembered_group: destination_group,
        import: false,
    })
}

/// Terminal endpoint resolution (spec "Terminal endpoint resolution" steps
/// 1-5; ADR 0705 D7 trash search, D10 name validation, R6 no null handle).
///
/// The name is taken from the directory first; a missing name is searched in
/// this pool's MIGRATION trash (D7). Steps 2-5 are applied on the observed
/// store; the result is the planner's [`Observation`].
fn resolve_terminal_endpoints<S: MigrationStoreRead>(
    store: &mut S,
    pool_id: i64,
    namespace: &[u8],
    name: &[u8],
    endpoint: TerminalEndpoint,
) -> Result<Observation, i32> {
    // D10: NULL or empty names are refused, not dereferenced.
    if name.is_empty() {
        return Err(-libc::EINVAL);
    }
    let namespace = namespace.to_vec();

    // Abort and the operator recovery observe the destination identity-only
    // and accept a name that resolves only through MIGRATION trash.
    let abort_shape = matches!(
        endpoint,
        TerminalEndpoint::Abort | TerminalEndpoint::Recover
    );

    // Step 1: the name, then this pool's MIGRATION trash (D7). A format-1
    // image is addressed by name only: its header object decides, whether or
    // not the TMAP still lists it (a Q2-hidden source stays addressable, and a
    // same-name format-2 destination takes the name first).
    let first = match store.directory_get(name)? {
        Some(id) => ImageRef {
            format: ImageFormat::V2,
            pool_id,
            namespace: namespace.clone(),
            name: name.to_vec(),
            id,
        },
        None => {
            let legacy = ImageRef {
                format: ImageFormat::V1,
                pool_id,
                namespace: namespace.clone(),
                name: name.to_vec(),
                id: Vec::new(),
            };
            if store.header_present(&legacy)? {
                legacy
            } else {
                let entry = store
                    .trash_list()?
                    .into_iter()
                    .find(|entry| {
                        entry.source == TRASH_SOURCE_MIGRATION && entry.name == name.to_vec()
                    })
                    .ok_or(-libc::ENOENT)?;
                ImageRef {
                    format: ImageFormat::V2,
                    pool_id,
                    namespace: namespace.clone(),
                    name: name.to_vec(),
                    id: entry.id,
                }
            }
        }
    };

    // Steps 2/3: the first-opened header and its record.
    if !store.header_present(&first)? {
        // A header-less name is the post-K3 trash state or the record-less
        // destination identity of an interrupted prepare Q4.
        if abort_shape
            && let Some(observation) =
                prepare_partial_observation(store, pool_id, &namespace, &first, None, endpoint)?
        {
            return Ok(observation);
        }
        return trash_only_observation(store, pool_id, first);
    }
    let features = store.image_features(&first)?;
    // A format-1 header has no feature mask: its 34-byte migration marker is
    // the "MIGRATING bit", so the record read decides (step 2).
    let first_record = if first.is_v1() {
        store.read_record(&first)?.ok_or(-libc::EINVAL)?
    } else {
        if features & FEATURE_MIGRATING == 0 {
            // Step 2: a header without the MIGRATING bit is not (or no longer)
            // migrating; only the commit resumes a post-K1 pair (D7/D4).
            if endpoint == TerminalEndpoint::Commit
                && let Some(observation) = commit_resume_after_k1(store, &first, features)?
            {
                return Ok(observation);
            }
            // D2/D8: a record-less header can be an interrupted prepare.
            if abort_shape
                && let Some(observation) = prepare_partial_observation(
                    store,
                    pool_id,
                    &namespace,
                    &first,
                    Some(features),
                    endpoint,
                )?
            {
                return Ok(observation);
            }
            return Err(-libc::EINVAL);
        }
        store.read_record(&first)?.ok_or(-libc::EINVAL)?
    };

    // Step 3: the record type selects the endpoint.
    let first_is_source = match first_record.header_type {
        HEADER_TYPE_SRC => true,
        HEADER_TYPE_DST => {
            // Commit/status/execute reopen the destination ordinarily; an
            // ABORTING destination fails -EROFS there.
            if !abort_shape && first_record.state == CLS_STATE_ABORTING {
                return Err(-libc::EROFS);
            }
            false
        }
        _ => return Err(-libc::EINVAL),
    };

    // Step 4: the peer, by the first record's immutable identity. An empty
    // `image_id` is a format-1 source: open by name with the old-format flag,
    // never as a format-2 identity (spec "Identity and detection").
    let peer = ImageRef {
        format: if first_record.image_id.is_empty() {
            ImageFormat::V1
        } else {
            ImageFormat::V2
        },
        pool_id: first_record.pool_id,
        namespace: first_record.pool_namespace.clone(),
        name: first_record.image_name.clone(),
        id: first_record.image_id.clone(),
    };
    let (source, destination) = if first_is_source {
        let source = endpoint_with_header(store, &first, features, Some(first_record.clone()))?;
        // D4 (V1-6): only a format-1 source with an EXECUTED record resumes a
        // destination that already lost its record at K1.
        let resume_ordinary = first.is_v1() && first_record.state == CLS_STATE_EXECUTED;
        let destination = if abort_shape {
            endpoint_identity_only(store, &peer)?
        } else {
            open_migrating_peer(store, &peer, resume_ordinary)?
        };
        (source, destination)
    } else {
        let source = if first_record.source_spec.is_empty() {
            open_migrating_peer(store, &peer, false)?
        } else {
            Endpoint::absent(ImageRef::default())
        };
        let destination = endpoint_with_header(store, &first, features, Some(first_record))?;
        (source, destination)
    };
    build_observation(
        store,
        pool_id,
        if first_is_source {
            Invocation::SourceName
        } else {
            Invocation::DestinationName
        },
        source,
        destination,
    )
}

/// The abort stepped-context transform (spec "Terminal progress callbacks"):
/// step `s` of `steps` reports `(n + total*(s-1), total*steps)`. An import
/// abort has one step (the destination trim), a paired abort two (revert then
/// trim).
fn stepped_progress(step: u64, steps: u64, done: u64, total: u64) -> (u64, u64) {
    (done + total * (step - 1), total * steps)
}

/// The abort progress wrapper: re-scales each step's `(n, total)` through
/// [`stepped_progress`] before invoking the caller callback.
struct AbortProgress {
    steps: u64,
    callback: Progress,
    data: *mut c_void,
}

impl AbortProgress {
    fn step(&self, step: u64) -> impl FnMut(u64, u64) -> i32 + '_ {
        let steps = self.steps;
        let callback = self.callback;
        let data = self.data;
        move |done, total| {
            let (done, total) = stepped_progress(step, steps, done, total);
            callback.map_or(0, |callback| unsafe { callback(done, total, data) })
        }
    }
}

/// Execute an import-only commit (K1, K5). Import commit never invokes the
/// caller progress callback.
fn execute_import_commit<S: MigrationImportStore>(
    store: &mut S,
    observation: &Observation,
    plan: &Plan,
) -> Result<(), i32> {
    let destination = &observation.destination.image;
    let mode = observation
        .destination
        .record
        .as_ref()
        .map(|record| record.mirror_image_mode)
        .unwrap_or(rustyrbd::migration_terminal::MIRROR_MODE_JOURNAL);
    for stage in plan.stages() {
        match stage {
            Stage::K1 => store.remove_record(destination)?,
            Stage::K5 => store.mirror_enable(destination, mode)?,
            _ => return Err(-libc::EOPNOTSUPP),
        }
        crate::migration_stop::stop_after(*stage)?;
    }
    Ok(())
}

/// Execute an import-only abort (B4, B7, B8, B9). The only progress step is
/// the destination trim (B9), reported through `progress`.
fn execute_import_abort<S: MigrationImportStore>(
    store: &mut S,
    observation: &Observation,
    plan: &Plan,
    progress: &AbortProgress,
) -> Result<(), i32> {
    let destination = &observation.destination.image;
    for stage in plan.stages() {
        match stage {
            Stage::B4 => store.set_record_state(destination, CLS_STATE_ABORTING, b"")?,
            Stage::B7 => {
                let mut ids: Vec<u64> = store
                    .snapshots(destination)?
                    .into_iter()
                    .map(|snapshot| snapshot.id)
                    .collect();
                ids.sort_unstable();
                for id in ids {
                    store.remove_snapshot(destination, id)?;
                }
            }
            Stage::B8 => store.group_remove_image(destination)?,
            Stage::B9 => {
                let mut step = progress.step(1);
                store.remove_image(destination, false, &mut step)?;
            }
            _ => return Err(-libc::EOPNOTSUPP),
        }
        crate::migration_stop::stop_after(*stage)?;
    }
    Ok(())
}

/// B1/B3/D5: open an image administratively, acquire its ownership and refuse
/// foreign watchers. The owner is closed again before the first durable
/// mutation, whose own lifecycle (the revert writer for B5, the from-trash
/// removal for K3, the destination removal for B9) takes its own ownership on
/// its own handle (ADR 0705 "Ordering vs exclusive lock").
fn veto_foreign_watchers(contexts: &mut RadosContextPair, image: &ImageRef) -> Result<(), i32> {
    let pair = contexts
        .for_pool_namespace(image.pool_id, &image.namespace)
        .map_err(context_errno)?;
    let mut lifecycle =
        crate::metadata_lifecycle::MetadataLifecycle::open_administrative(pair, &image.id)?;
    if let Err(status) = lifecycle.prepare() {
        let close = lifecycle.close();
        if close != 0 {
            diag!("WARNING RBD migration owner close failed ({close})");
        }
        return Err(status);
    }
    let own_client = match lifecycle.watch_client_id() {
        Ok(client) => client,
        Err(status) => {
            let close = lifecycle.close();
            if close != 0 {
                diag!("WARNING RBD migration owner close failed ({close})");
            }
            return Err(status);
        }
    };
    let verdict = lifecycle.with_head(|contexts, _head, _migration_active| {
        if crate::image_api::has_foreign_watchers(contexts, &image.id, Some(own_client))? {
            return Err(-libc::EBUSY);
        }
        Ok(())
    });
    let close = lifecycle.close();
    verdict??;
    if close != 0 {
        return Err(close);
    }
    Ok(())
}

/// The watcher veto of one endpoint (B1/B3/D5): a format-1 image has no lock
/// and no watch of its own, so every `<name>.rbd` watcher is foreign unless it
/// is rbd-mirror; a format-2 image takes its administrative ownership probe.
fn veto_endpoint(contexts: &mut RadosContextPair, image: &ImageRef) -> Result<(), i32> {
    if image.is_v1() {
        // The header object lives in the image's own pool and namespace, which
        // may differ from the caller's (a cross-pool destination).
        let pair = contexts
            .for_pool_namespace(image.pool_id, &image.namespace)
            .map_err(context_errno)?;
        let object = CString::new(image.header_object_name()).map_err(|_| -libc::EINVAL)?;
        if crate::image_api::has_foreign_object_watchers(&pair, &object, None)? {
            return Err(-libc::EBUSY);
        }
        return Ok(());
    }
    veto_foreign_watchers(contexts, image)
}

/// B1 and B3: the source ownership probe and the destination watcher veto,
/// before the abort's first write.
fn veto_abort_endpoints(
    contexts: &mut RadosContextPair,
    observation: &Observation,
) -> Result<(), i32> {
    for endpoint in [&observation.source, &observation.destination] {
        if !endpoint.header_present {
            continue;
        }
        veto_endpoint(contexts, &endpoint.image)?;
    }
    Ok(())
}

/// The mirror mode to restore on the destination: the record's captured mode
/// while it still exists (K1 not yet run), else the D3 fallback from the
/// destination's JOURNALING feature.
fn destination_restore_mode(observation: &Observation) -> u8 {
    observation.destination.record.as_ref().map_or_else(
        || {
            if observation.destination.journaling {
                MIRROR_MODE_JOURNAL
            } else {
                MIRROR_MODE_SNAPSHOT
            }
        },
        |record| record.mirror_image_mode,
    )
}

/// Execute a paired (image-to-image) commit: K1, D6, K2, K3, K4 in plan order.
/// The caller progress callback reaches only K3's source trim, as
/// `(object_no, object_count)` without a step offset (spec "Terminal progress
/// callbacks"); a negative return stops the trim and becomes the result.
fn execute_paired_commit<S: MigrationCommitStore>(
    store: &mut S,
    observation: &Observation,
    plan: &Plan,
    (callback, data): (Progress, *mut c_void),
) -> Result<(), i32> {
    let source = &observation.source.image;
    let destination = &observation.destination.image;
    let mode = destination_restore_mode(observation);
    for stage in plan.stages() {
        match stage {
            Stage::K1 => store.remove_record(destination)?,
            Stage::D6 => store.mirror_enable(destination, mode)?,
            Stage::K2 => {
                let mut ids = Vec::new();
                for snapshot in store.snapshots(source)? {
                    // Stock K2 refuses a non-USER source snapshot.
                    if !snapshot.user {
                        return Err(-libc::EBUSY);
                    }
                    ids.push(snapshot.id);
                }
                // Newest first.
                ids.sort_unstable_by(|left, right| right.cmp(left));
                for id in ids {
                    store.remove_snapshot(source, id)?;
                }
            }
            Stage::K3 => {
                let mut forward = |object: u64, count: u64| {
                    callback.map_or(0, |callback| unsafe { callback(object, count, data) })
                };
                store.remove_image(source, true, &mut forward)?;
            }
            Stage::K4 => {
                // The source is gone: a stale MIGRATION entry is only logged
                // (spec K4), the commit itself succeeded.
                if let Err(status) = store.trash_remove(source)
                    && status != -libc::ENOENT
                {
                    diag!(
                        "WARNING RBD migration commit: MIGRATION trash entry removal failed ({status})"
                    );
                }
            }
            _ => return Err(-libc::EOPNOTSUPP),
        }
        crate::migration_stop::stop_after(*stage)?;
    }
    Ok(())
}

/// The planner's refusal for a resolved terminal operation: the refusal errno
/// as-is, success for an already-completed operation, and `-EOPNOTSUPP` for a
/// non-empty plan whose stages are not implemented. Every terminal flow
/// (import S5, paired commit S7, paired abort S8/S9) executes its own plan, so
/// this helper only backs the planner refusal tests.
#[cfg(test)]
fn terminal_refusal(
    terminal: rustyrbd::migration_terminal::Terminal,
    observation: &Observation,
) -> c_int {
    match rustyrbd::migration_terminal::plan(terminal, observation) {
        Err(status) => status,
        Ok(plan) if plan.is_empty() => 0,
        Ok(_) => -libc::EOPNOTSUPP,
    }
}

/// The codec record of one observed migration record.
fn record_to_spec(record: &MigrationRecord) -> MigrationSpec {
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

pub(crate) fn native_import_destination_state(
    contexts: &mut RadosContextPair,
    image_id: &[u8],
) -> Result<Option<u8>, c_int> {
    let Some(spec) = read_migration_spec(contexts, &ImageRef::by_id(image_id))? else {
        return Ok(None);
    };
    if spec.header_type != MIGRATION_HEADER_TYPE_DST
        || !matches!(
            spec.state,
            MIGRATION_STATE_PREPARING
                | MIGRATION_STATE_PREPARED
                | MIGRATION_STATE_EXECUTING
                | MIGRATION_STATE_EXECUTED
        )
    {
        return Ok(None);
    }
    validate_migration_backing(&spec)?;
    Ok(Some(spec.state))
}

pub(crate) fn validate_migration_backing(spec: &MigrationSpec) -> Result<(), c_int> {
    if spec.pool_id == -1 && !spec.source_spec.is_empty() {
        parse_import_spec(&spec.source_spec).map(|_| ())
    } else if spec.pool_id >= 0 && spec.source_spec.is_empty() {
        Ok(())
    } else {
        Err(-libc::EINVAL)
    }
}

/// Write the image's migration spec with the pinned `migration_set`.
pub(crate) fn write_migration_spec(
    contexts: &mut RadosContextPair,
    image: &ImageRef,
    spec: &MigrationSpec,
) -> c_int {
    let payload = match enc_migration_spec(spec) {
        Ok(payload) => payload,
        Err(status) => return status,
    };
    let Ok(object) = migration_record_object(image) else {
        return -libc::EINVAL;
    };
    contexts.write_metadata_class_object(&object, c"rbd", c"migration_set", &payload)
}

/// Advance an existing migration without reinitializing its header.
fn set_migration_state(
    contexts: &mut RadosContextPair,
    image: &ImageRef,
    spec: &MigrationSpec,
) -> c_int {
    let mut payload = vec![spec.state];
    let Ok(length) = u32::try_from(spec.state_description.len()) else {
        return -libc::E2BIG;
    };
    payload.extend_from_slice(&length.to_le_bytes());
    payload.extend_from_slice(&spec.state_description);
    let Ok(object) = migration_record_object(image) else {
        return -libc::EINVAL;
    };
    contexts.write_metadata_class_object(&object, c"rbd", c"migration_set_state", &payload)
}

/// Advance the reciprocal source marker of an ordinary migration.
fn advance_ordinary_source(
    source: &NativeSourceReader,
    destination: &RadosContextPair,
    destination_id: &[u8],
    state: u8,
) -> Result<(), c_int> {
    let mut contexts = source
        .handle
        .contexts()
        .duplicate_metadata_pair()
        .map_err(context_errno)?;
    // The source record lives on the source's header object: `rbd_header.<id>`
    // for a format-2 source, `<name>.rbd` for a format-1 one.
    let image = ImageRef {
        format: source.format,
        pool_id: source.pool_id,
        namespace: source.pool_namespace.clone(),
        name: source.image_name.clone(),
        id: source.image_id.clone(),
    };
    let mut source_spec = read_migration_spec(&mut contexts, &image)?.ok_or(-libc::ESTALE)?;
    let (pool, namespace) = destination.metadata_location();
    if source_spec.header_type != MIGRATION_HEADER_TYPE_SRC
        || source_spec.image_id != destination_id
        || source_spec.pool_id != pool
        || source_spec.pool_namespace != namespace
    {
        return Err(-libc::ESTALE);
    }
    if source_spec.state == state
        || (state == MIGRATION_STATE_EXECUTING && source_spec.state == MIGRATION_STATE_EXECUTED)
    {
        return notify_migration_header(&contexts, &image);
    }
    if !matches!(
        (source_spec.state, state),
        (MIGRATION_STATE_PREPARED, MIGRATION_STATE_EXECUTING)
            | (MIGRATION_STATE_EXECUTING, MIGRATION_STATE_EXECUTED)
    ) {
        return Err(-libc::EINVAL);
    }
    source_spec.state = state;
    let status = set_migration_state(&mut contexts, &image, &source_spec);
    if status != 0 {
        return Err(status);
    }
    notify_migration_header(&contexts, &image)
}

/// Notify the image header object that carries the record
/// (`rbd_header.<id>` / `<name>.rbd`), so open clients refresh it.
fn notify_migration_header(contexts: &RadosContextPair, image: &ImageRef) -> Result<(), c_int> {
    let object = migration_record_object(image)?;
    let status = contexts.notify_image_object(&object);
    if status != 0 { Err(status) } else { Ok(()) }
}

/// Report the migration state of one image by name.
///
/// # Safety
/// `io` is a live ioctx, `image_name` is NUL-terminated, `status` is live for
/// one `RbdImageMigrationStatus`, and `status_size` is its size.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_migration_status(
    io: *mut c_void,
    image_name: *const c_char,
    status: *mut RbdImageMigrationStatus,
    status_size: usize,
) -> c_int {
    if io.is_null() || image_name.is_null() || status.is_null() {
        return -libc::EINVAL;
    }
    if status_size != std::mem::size_of::<RbdImageMigrationStatus>() {
        return -libc::ERANGE;
    }
    let name = unsafe { CStr::from_ptr(image_name) }.to_bytes();
    if name.is_empty() {
        return -libc::EINVAL;
    }
    let mut contexts = match unsafe { RadosContextPair::duplicate_from(io) } {
        Ok(contexts) => contexts,
        Err(error) => return context_errno(error),
    };
    let (pool_id, namespace) = contexts.metadata_location();
    let namespace = namespace.to_vec();
    let observation = match resolve_terminal_endpoints(
        &mut contexts,
        pool_id,
        &namespace,
        name,
        TerminalEndpoint::Status,
    ) {
        Ok(observation) => observation,
        Err(status) => return status,
    };
    // The state and description are the first-opened record's (step 5); the
    // post-K3 trash-only state has no header to report.
    let first = match observation.invocation {
        Invocation::SourceName => observation.source.record.as_ref(),
        Invocation::DestinationName => observation.destination.record.as_ref(),
        _ => return -libc::ENOENT,
    };
    let Some(first) = first else {
        return -libc::ENOENT;
    };
    let (source, dest) = if observation.source.record.is_some() {
        let source = &observation.source.image;
        let dest = &observation.destination.image;
        (
            (
                source.pool_id,
                source.namespace.clone(),
                source.name.clone(),
                source.id.clone(),
            ),
            (
                dest.pool_id,
                dest.namespace.clone(),
                dest.name.clone(),
                dest.id.clone(),
            ),
        )
    } else {
        // Import-only: the external source identity comes from the record.
        let dest = &observation.destination.image;
        (
            (
                first.pool_id,
                first.pool_namespace.clone(),
                first.image_name.clone(),
                first.image_id.clone(),
            ),
            (
                dest.pool_id,
                dest.namespace.clone(),
                dest.name.clone(),
                dest.id.clone(),
            ),
        )
    };
    let mut strings = [ptr::null_mut(); 7];
    for (index, bytes) in [
        &source.1,
        &source.2,
        &source.3,
        &dest.1,
        &dest.2,
        &dest.3,
        &first.state_description,
    ]
    .into_iter()
    .enumerate()
    {
        match alloc_string(bytes) {
            Ok(value) => strings[index] = value,
            Err(status) => {
                for value in strings {
                    unsafe {
                        libc::free(value.cast());
                    }
                }
                return status;
            }
        }
    }
    unsafe {
        status.write(RbdImageMigrationStatus {
            source_pool_id: source.0,
            source_pool_namespace: strings[0],
            source_image_name: strings[1],
            source_image_id: strings[2],
            dest_pool_id: dest.0,
            dest_pool_namespace: strings[3],
            dest_image_name: strings[4],
            dest_image_id: strings[5],
            state: c_state(first.state),
            state_description: strings[6],
        });
    }
    0
}

/// Free the seven strings of one `rbd_image_migration_status_t` slot.
///
/// # Safety
/// `status` is a slot produced by `rbd_migration_status`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_migration_status_cleanup(status: *mut RbdImageMigrationStatus) {
    if status.is_null() {
        return;
    }
    unsafe {
        let slot = &*status;
        for string in [
            slot.source_pool_namespace,
            slot.source_image_name,
            slot.source_image_id,
            slot.dest_pool_namespace,
            slot.dest_image_name,
            slot.dest_image_id,
            slot.state_description,
        ] {
            if !string.is_null() {
                libc::free(string.cast::<c_void>());
            }
        }
    }
}

/// Prepare a migration of one image to a new pool (and name).
///
/// Orders that cannot represent a 64-bit object size return `-EINVAL` before
/// destination creation. The reference errno for this boundary is unqualified.
///
/// # Safety
/// `io` and `dest_io` are live ioctx handles; `image_name` and
/// `dest_image_name` are NUL-terminated; `opts` is a live options handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_migration_prepare(
    io: *mut c_void,
    image_name: *const c_char,
    dest_io: *mut c_void,
    dest_image_name: *const c_char,
    opts: *mut c_void,
) -> c_int {
    let opts = match unsafe { image_options::snapshot(opts) } {
        Ok(opts) => opts,
        Err(status) => return status,
    };
    unsafe { prepare_impl(io, image_name, dest_io, dest_image_name, &opts) }
}

unsafe fn prepare_impl(
    io: *mut c_void,
    image_name: *const c_char,
    dest_io: *mut c_void,
    dest_image_name: *const c_char,
    opts: &BTreeMap<c_int, Value>,
) -> c_int {
    if io.is_null() || image_name.is_null() || dest_io.is_null() || dest_image_name.is_null() {
        return -libc::EINVAL;
    }
    let name = unsafe { CStr::from_ptr(image_name) };
    if name.to_bytes().is_empty() {
        return -libc::EINVAL;
    }
    let dest_name = unsafe { CStr::from_ptr(dest_image_name) };
    // An empty destination name means the source name (spec "Persistent
    // identity and normal prepare").
    let dest_name = if dest_name.to_bytes().is_empty() {
        name.to_bytes().to_vec()
    } else {
        dest_name.to_bytes().to_vec()
    };

    let mut contexts = match unsafe { RadosContextPair::duplicate_from(io) } {
        Ok(contexts) => contexts,
        Err(error) => return context_errno(error),
    };
    let observation = match contexts.observe_read_only_head_by_name_allocated(name.to_bytes()) {
        Ok(observation) => observation,
        Err(error) => return head_errno(error),
    };
    let (src_pool_id, src_namespace) = contexts.metadata_location();
    let src_namespace = src_namespace.to_vec();
    // The format is the observation's (spec "Identity and detection"): a
    // format-1 image has no ID and is referenced by name, format 2 by its ID.
    let source = ImageRef {
        format: observation.format(),
        pool_id: src_pool_id,
        namespace: src_namespace.clone(),
        name: name.to_bytes().to_vec(),
        id: observation.image_id,
    };
    let head = &observation.head;
    let src_size = head.header().size;
    let src_features = head.header().features;
    let src_order = head.header().order;
    let src_parent = head.parent().cloned();
    let src_parent_overlap = head.parent_overlap().unwrap_or(0);

    // This read-only observation has no image watch of its own. Every header
    // watcher is therefore external unless its address belongs to mirroring.
    // The watched object is the source header (`rbd_header.<id>` /
    // `<name>.rbd`), so a format-1 source vetoes on its own header object.
    let source_header_object = match CString::new(source.header_object_name()) {
        Ok(object) => object,
        Err(_) => return -libc::EINVAL,
    };
    match crate::image_api::has_foreign_object_watchers(&contexts, &source_header_object, None) {
        Ok(false) => {}
        Ok(true) => return -libc::EBUSY,
        Err(status) => return status,
    }

    // The pinned reference only supports format 2 destinations.
    let format = option_number(opts, OPT_FORMAT).unwrap_or(2);
    if format != 2 {
        return -libc::EINVAL;
    }
    let features = option_number(opts, OPT_FEATURES).unwrap_or(src_features);
    if features & !FEATURES_ALL != 0 {
        return -libc::ENOSYS;
    }
    let flatten = option_number(opts, OPT_FLATTEN).unwrap_or(0) != 0;
    let source_object_size = match migration_object_order(None, src_order) {
        Ok((_, size)) => size,
        Err(status) => return status,
    };
    let (order, object_size) =
        match migration_object_order(option_number(opts, OPT_ORDER), src_order) {
            Ok(value) => value,
            Err(status) => return status,
        };
    let stripe_unit = option_number(opts, OPT_STRIPE_UNIT).unwrap_or_else(|| {
        head.stripe()
            .map(|geometry| geometry.unit)
            .unwrap_or(source_object_size)
    });
    let stripe_count = option_number(opts, OPT_STRIPE_COUNT)
        .unwrap_or_else(|| head.stripe().map(|geometry| geometry.count).unwrap_or(1));
    let nondefault_striping = stripe_unit != object_size || stripe_count != 1;
    let features = match normalize_features(features, nondefault_striping) {
        Ok(features) => features,
        Err(status) => return status,
    };
    let data_pool = destination_pool_option(Some(opts)).map(|pool| pool.to_bytes().to_vec());

    let dest_contexts = match unsafe { RadosContextPair::duplicate_from(dest_io) } {
        Ok(contexts) => contexts,
        Err(error) => return context_errno(error),
    };
    let (dest_pool_id, dest_namespace) = dest_contexts.metadata_location();
    // The destination ID is generated before the image exists so the source
    // record can name it (spec Q3 before Q4).
    let dest_id = match crate::rados_context::random_image_id() {
        Ok(id) => id.into_bytes(),
        Err(status) => return status,
    };
    let destination = ImageRef {
        format: ImageFormat::V2,
        pool_id: dest_pool_id,
        namespace: dest_namespace.to_vec(),
        name: dest_name,
        id: dest_id.clone(),
    };
    let request = PrepareRequest {
        geometry: DestinationImage {
            id: dest_id,
            size: src_size,
            features,
            order,
            stripe_unit,
            stripe_count,
            data_pool,
        },
        // The common clone parent; `flatten` creates a plain destination. A
        // source parent is a clone even when its HEAD overlap is zero.
        parent: if flatten { None } else { src_parent },
        parent_overlap: src_parent_overlap,
        flatten,
    };
    prepare_on_store(
        &mut contexts,
        &source,
        &destination,
        &request,
        veto_abort_endpoints,
    )
}

/// What Q0 resolved beyond the durable state: the destination geometry and the
/// clone decision. Nothing here is durable until Q3.
struct PrepareRequest {
    geometry: DestinationImage,
    /// The common clone parent, `None` for a plain destination.
    parent: Option<rustyrbd::ParentSpec>,
    parent_overlap: u64,
    flatten: bool,
}

/// The observed state a normal prepare plans from: the source by identity and
/// a destination that does not exist yet.
fn prepare_observation<S: MigrationStoreRead>(
    store: &mut S,
    source: &ImageRef,
    destination: &ImageRef,
) -> Result<Observation, i32> {
    let features = store.image_features(source)?;
    let record = store.read_record(source)?;
    let source_endpoint = endpoint_with_header(store, source, features, record)?;
    let name_mapping = match store.directory_get_in(
        destination.pool_id,
        &destination.namespace,
        &destination.name,
    )? {
        Some(id) if id == destination.id => NameMapping::SelfId,
        Some(id) => NameMapping::OtherId(id),
        None => NameMapping::Absent,
    };
    let mut destination_endpoint = Endpoint::absent(destination.clone());
    // The destination header does not exist yet. Its identity does once the
    // destination's own directory entry exists; the default same-name
    // destination resolves to the source until Q2 unlinks it.
    destination_endpoint.identity_present = name_mapping == NameMapping::SelfId;
    destination_endpoint.name_mapping = name_mapping;
    let source_pool_mode = store.pool_mirror_mode(source.pool_id)?;
    let destination_pool_mode = store.pool_mirror_mode(destination.pool_id)?;
    let group = match store.group_of(source)? {
        Some(_) => GroupState::Source,
        None => GroupState::None,
    };
    // The prepare plan does not consult the child relink state: Q9 enumerates
    // the registrations of each migrated snapshot itself.
    Ok(Observation {
        invocation: Invocation::SourceName,
        source: source_endpoint,
        destination: destination_endpoint,
        trash: None,
        group,
        source_pool_mode,
        destination_pool_mode,
        children: ChildrenState::None,
        remembered_group: None,
        import: false,
    })
}

/// Execute the planner's prepare stage list Q1-Q9 (spec "Prepare persistent
/// stages"). `captured` receives the Q1 mirror state, which only memory holds
/// until Q6 writes it into the destination record (R8).
fn execute_prepare<S: MigrationStore>(
    store: &mut S,
    observation: &Observation,
    plan: &Plan,
    request: &PrepareRequest,
    captured: &mut MirrorState,
) -> Result<(), i32> {
    let source = &observation.source.image;
    let destination = &observation.destination.image;
    let group = store.group_of(source)?;
    let mut snap_seqs = BTreeMap::new();
    for stage in plan.stages() {
        match stage {
            Stage::Q1 => {
                *captured = store.mirror_state(source)?;
                if captured.record_present {
                    store.mirror_disable(source)?;
                }
            }
            Stage::Q2 => store.source_unlink(source)?,
            Stage::Q3 => {
                // The source record names the destination identity before the
                // destination exists (Q3 before Q4). Its `mirroring` flag only
                // records that a mirror record existed at Q1; the mode is
                // always JOURNAL here (R8).
                store.write_record(
                    source,
                    &MigrationRecord {
                        header_type: HEADER_TYPE_SRC,
                        pool_id: destination.pool_id,
                        pool_namespace: destination.namespace.clone(),
                        image_name: destination.name.clone(),
                        image_id: destination.id.clone(),
                        snap_seqs: BTreeMap::new(),
                        overlap: 0,
                        flatten: request.flatten,
                        mirroring: captured.record_present,
                        state: rustyrbd::migration_terminal::STATE_PREPARING,
                        state_description: Vec::new(),
                        mirror_image_mode: MIRROR_MODE_JOURNAL,
                        source_spec: Vec::new(),
                    },
                )?;
            }
            Stage::Q4 => store.create_destination(
                destination,
                &request.geometry,
                request.parent.as_ref(),
                request.parent_overlap,
            )?,
            Stage::Q5 => {
                snap_seqs = store.copy_snapshot_structure(source, destination, request.flatten)?;
                store.copy_metadata(source, destination)?;
            }
            Stage::Q6 => store.write_record(
                destination,
                &MigrationRecord {
                    header_type: HEADER_TYPE_DST,
                    pool_id: source.pool_id,
                    pool_namespace: source.namespace.clone(),
                    image_name: source.name.clone(),
                    image_id: source.id.clone(),
                    snap_seqs: snap_seqs.clone(),
                    // The migration overlap is the source HEAD size.
                    overlap: request.geometry.size,
                    flatten: request.flatten,
                    mirroring: captured.enabled,
                    state: rustyrbd::migration_terminal::STATE_PREPARING,
                    state_description: Vec::new(),
                    mirror_image_mode: captured.mode,
                    source_spec: Vec::new(),
                },
            )?,
            Stage::Q7 => {
                if let Some(group) = &group {
                    store.group_remove_image(source)?;
                    store.group_add_image(group, destination)?;
                }
            }
            Stage::Q8 => {
                store.set_record_state(
                    source,
                    rustyrbd::migration_terminal::STATE_PREPARED,
                    b"",
                )?;
                store.set_record_state(
                    destination,
                    rustyrbd::migration_terminal::STATE_PREPARED,
                    b"",
                )?;
            }
            Stage::Q9 => {
                store.notify(destination)?;
                // Q9: relink the children of every migrated snapshot forward.
                crate::image_api::migration_children::relink_children(store, source, destination)?;
            }
            _ => return Err(-libc::EOPNOTSUPP),
        }
        crate::migration_stop::stop_after(*stage)?;
    }
    Ok(())
}

/// One endpoint of a known identity: its header, features and record when the
/// header object exists, otherwise the absent endpoint.
fn endpoint_or_absent<S: MigrationStoreRead>(
    store: &mut S,
    image: &ImageRef,
) -> Result<Endpoint, i32> {
    if !store.header_present(image)? {
        let mut endpoint = Endpoint::absent(image.clone());
        // A header-less destination of an interrupted Q4 keeps its identity:
        // the directory entry naming its own ID (the source's own name is
        // unlinked before Q4, so a mapping to the source ID is not this image).
        endpoint.identity_present =
            store.directory_get_in(image.pool_id, &image.namespace, &image.name)?
                == Some(image.id.clone());
        return Ok(endpoint);
    }
    let features = store.image_features(image)?;
    let record = store.read_record(image)?;
    endpoint_with_header(store, image, features, record)
}

/// The normal paired prepare over a store: observe, plan Q1-Q9, execute, and
/// on failure run own compensation (ADR 0705 D8) instead of leaving the pair
/// in the state stock's crashed prepare leaves (R5).
///
/// The compensation works on the identities Q0 already resolved: after Q4 the
/// default destination name is the source name, so a name lookup would find
/// the record-less destination and never the trashed source. `fence` is the
/// abort's B1/B3 ownership and watcher fence.
fn prepare_on_store<S: MigrationStore>(
    store: &mut S,
    source: &ImageRef,
    destination: &ImageRef,
    request: &PrepareRequest,
    fence: impl FnOnce(&mut S, &Observation) -> Result<(), i32>,
) -> c_int {
    // Q0: every revision must agree with HEAD about having a parent. Stock
    // only discovers the disagreement in its snapshot copy, where DEEP_FLATTEN
    // strips the parent from the already copied snapshots (they read zeros
    // where the parent had data) or the copy fails mid-prepare with -EEXIST;
    // own refuses before the first durable write and `flatten` is the
    // supported path.
    if let Err(status) =
        rustyrbd::migration_store::validate_revision_parents(store, source, request.flatten)
    {
        return status;
    }
    let observation = match prepare_observation(store, source, destination) {
        Ok(observation) => observation,
        Err(status) => return status,
    };
    // Q0: a format-1 source that already carries a migration record is a
    // migration source; its writable open is `-EROFS` (spec Q0, "Refusals
    // stock applies"). A format-2 source keeps the planner's `-EINVAL`.
    if source.is_v1() && observation.source.record.is_some() {
        return -libc::EROFS;
    }
    let plan = match rustyrbd::migration_terminal::plan(
        rustyrbd::migration_terminal::Terminal::Prepare,
        &observation,
    ) {
        Ok(plan) => plan,
        Err(status) => return status,
    };
    let mut captured = MirrorState::default();
    let status = match execute_prepare(store, &observation, &plan, request, &mut captured) {
        Ok(()) => return 0,
        Err(status) => status,
    };
    // A lab stage stop is not a prepare failure: the durable state is the
    // state a crash after that stage leaves, so compensation must not run.
    if crate::migration_stop::is_stop(status) {
        return status;
    }
    let compensation = compensate_prepare(store, source, destination, fence);
    if compensation != 0 {
        diag!("WARNING RBD migration prepare compensation failed ({compensation})");
        return status;
    }
    // A failed Q3 leaves no source record, so the abort plan cannot restore the
    // captured mirror policy: prepare does it directly (spec Q3 compensation).
    if captured.enabled
        && store.read_record(source).ok().flatten().is_none()
        && let Err(mirror) = store.mirror_enable(source, captured.mode)
    {
        diag!("WARNING RBD migration prepare mirror restore failed ({mirror})");
    }
    status
}

/// Own prepare compensation (ADR 0705 D8): the regular abort stage list over
/// the already-known pair, so Q4's record-less destination is removed by ID
/// and Q2's partly unlinked name is restored (D2).
fn compensate_prepare<S: MigrationStore>(
    store: &mut S,
    source: &ImageRef,
    destination: &ImageRef,
    fence: impl FnOnce(&mut S, &Observation) -> Result<(), i32>,
) -> c_int {
    let observation = match (|| -> Result<Observation, i32> {
        let source_endpoint = endpoint_or_absent(store, source)?;
        let destination_endpoint = endpoint_or_absent(store, destination)?;
        build_observation(
            store,
            source.pool_id,
            Invocation::SourceName,
            source_endpoint,
            destination_endpoint,
        )
    })() {
        Ok(observation) => observation,
        Err(status) => return status,
    };
    let plan = match rustyrbd::migration_terminal::plan(
        rustyrbd::migration_terminal::Terminal::PrepareCompensation,
        &observation,
    ) {
        Ok(plan) => plan,
        Err(status) => return status,
    };
    if plan.is_empty() {
        return 0;
    }
    if let Err(status) = fence(store, &observation) {
        return status;
    }
    // No caller callback exists for a prepare failure; the revert's return is
    // ignored by contract anyway.
    let progress = AbortProgress {
        steps: 2,
        callback: None,
        data: ptr::null_mut(),
    };
    match execute_paired_abort(store, &observation, &plan, &progress) {
        Ok(()) => 0,
        Err(status) => status,
    }
}

/// Prepare an import migration from a remote `source_spec`.
///
/// # Safety
/// `source_spec` and `dest_image_name` are NUL-terminated; `dest_io` is a
/// live ioctx and `opts` is a live options handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_migration_prepare_import(
    source_spec: *const c_char,
    dest_io: *mut c_void,
    dest_image_name: *const c_char,
    opts: *mut c_void,
) -> c_int {
    if source_spec.is_null() || dest_io.is_null() || dest_image_name.is_null() {
        return -libc::EINVAL;
    }
    let source_spec = unsafe { CStr::from_ptr(source_spec) };
    if source_spec.to_bytes().is_empty() {
        return -libc::EINVAL;
    }
    let name = unsafe { CStr::from_ptr(dest_image_name) };
    if name.to_bytes().is_empty() {
        return -libc::EINVAL;
    }
    let opts = match unsafe { image_options::snapshot(opts) } {
        Ok(opts) => opts,
        Err(status) => return status,
    };
    let kind = match parse_import_spec(source_spec.to_bytes()) {
        Ok(kind) => kind,
        Err(status) => return status,
    };
    let local_contexts = match unsafe { RadosContextPair::duplicate_from(dest_io) } {
        Ok(contexts) => contexts,
        Err(error) => return context_errno(error),
    };
    let (source, normalized_source_spec) =
        match ImportSource::open_for_prepare(&local_contexts, kind) {
            Ok(source) => source,
            Err(status) => return status,
        };
    let (source_name, source_id) = source.identity();
    let source_name = source_name.to_vec();
    let source_id = source_id.to_vec();
    let source_namespace = source.pool_namespace().to_vec();
    let source_size = source.head_size();
    let snapshots = source.snapshots().to_vec();
    let mut dest_contexts = match unsafe { RadosContextPair::duplicate_from(dest_io) } {
        Ok(contexts) => contexts,
        Err(error) => return context_errno(error),
    };
    let create_status = create_import_destination(&mut dest_contexts, name, source_size, &opts);
    if create_status != 0 {
        diag!("import prepare stage=create_destination status={create_status}");
        return create_status;
    }
    let dest_id = match dest_contexts.observe_image_id(name.to_bytes()) {
        Ok(id) => id.value,
        Err(error) => {
            remove_child_image(&mut dest_contexts, name, None);
            return read_errno(error);
        }
    };
    let snap_seqs = match stage_import_snapshots(&mut dest_contexts, name, &snapshots, source_size)
    {
        Ok(snap_seqs) => snap_seqs,
        Err(status) => {
            diag!("import prepare stage=snapshot_metadata status={status}");
            remove_child_image(&mut dest_contexts, name, Some(&dest_id));
            return status;
        }
    };
    let mut migration = MigrationSpec {
        header_type: MIGRATION_HEADER_TYPE_DST,
        pool_id: -1,
        pool_namespace: source_namespace,
        image_name: source_name,
        image_id: source_id,
        snap_seqs,
        overlap: source_size,
        flatten: true,
        mirroring: false,
        state: MIGRATION_STATE_PREPARING,
        state_description: Vec::new(),
        mirror_image_mode: MIRROR_IMAGE_MODE_JOURNAL,
        source_spec: normalized_source_spec,
    };
    let status = write_migration_spec(&mut dest_contexts, &ImageRef::by_id(&dest_id), &migration);
    if status != 0 {
        remove_child_image(&mut dest_contexts, name, Some(&dest_id));
        return status;
    }
    migration.state = MIGRATION_STATE_PREPARED;
    let status = set_migration_state(&mut dest_contexts, &ImageRef::by_id(&dest_id), &migration);
    if status != 0 {
        remove_child_image(&mut dest_contexts, name, Some(&dest_id));
        return status;
    }
    0
}

/// Execute a prepared migration: copy the source data to the destination.
///
/// # Safety
/// `io` is a live ioctx and `image_name` is NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_migration_execute(
    io: *mut c_void,
    image_name: *const c_char,
) -> c_int {
    unsafe { execute_impl(io, image_name, (None, ptr::null_mut())) }
}

/// Execute a prepared migration with a progress callback.
///
/// # Safety
/// The pointer requirements of `rbd_migration_execute` apply, plus a live
/// `cb` callback or null and `cbdata` that stays valid for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_migration_execute_with_progress(
    io: *mut c_void,
    image_name: *const c_char,
    cb: Progress,
    cbdata: *mut c_void,
) -> c_int {
    unsafe { execute_impl(io, image_name, (cb, cbdata)) }
}

unsafe fn execute_impl(
    io: *mut c_void,
    image_name: *const c_char,
    progress: (Progress, *mut c_void),
) -> c_int {
    if io.is_null() || image_name.is_null() {
        return -libc::EINVAL;
    }
    let name = unsafe { CStr::from_ptr(image_name) };
    if name.to_bytes().is_empty() {
        return -libc::EINVAL;
    }

    // Resolve either endpoint (spec steps 1-5) to the destination's
    // immutable identity.
    let mut contexts = match unsafe { RadosContextPair::duplicate_from(io) } {
        Ok(contexts) => contexts,
        Err(error) => return context_errno(error),
    };
    let (pool_id, namespace) = contexts.metadata_location();
    let namespace = namespace.to_vec();
    let observation = match resolve_terminal_endpoints(
        &mut contexts,
        pool_id,
        &namespace,
        name.to_bytes(),
        TerminalEndpoint::Execute,
    ) {
        Ok(observation) => observation,
        Err(status) => return status,
    };
    let destination_record = match observation.destination.record {
        Some(record) => record,
        None => return -libc::EINVAL,
    };
    // Step 5: the state used is the first-opened record's.
    let proof = match observation.invocation {
        Invocation::SourceName => match observation.source.record.as_ref() {
            Some(record) => record,
            None => return -libc::EINVAL,
        },
        _ => &destination_record,
    };
    if !matches!(
        proof.state,
        MIGRATION_STATE_PREPARED | MIGRATION_STATE_EXECUTING
    ) {
        return -libc::EINVAL;
    }
    let mut spec = record_to_spec(&destination_record);
    if let Err(status) = validate_migration_backing(&spec) {
        return status;
    }
    let ordinary = spec.pool_id >= 0;
    let destination_image = observation.destination.image;
    let mut spec_contexts = match contexts
        .for_pool_namespace(destination_image.pool_id, &destination_image.namespace)
    {
        Ok(contexts) => contexts,
        Err(error) => return context_errno(error),
    };
    let src_id = destination_image.id.clone();
    if ordinary {
        // The pair must still reference each other by pool, namespace and ID.
        let Some(source_record) = &observation.source.record else {
            return -libc::ESTALE;
        };
        if source_record.header_type != MIGRATION_HEADER_TYPE_SRC
            || source_record.image_id != src_id
            || source_record.pool_id != destination_image.pool_id
            || source_record.pool_namespace != destination_image.namespace
        {
            return -libc::ESTALE;
        }
    } else if spec.source_spec.is_empty() {
        return -libc::ESTALE;
    }
    let source = if ordinary {
        match NativeSourceReader::open_ordinary(&spec_contexts, &spec, &src_id, None) {
            Ok(reader) => ImportSource::Native(reader),
            Err(status) => return status,
        }
    } else {
        match ImportSource::open_persisted(
            &spec_contexts,
            &spec.source_spec,
            None,
            Some(spec.overlap),
        ) {
            Ok(source) => source,
            Err(status) => return status,
        }
    };
    let (source_name, source_id) = source.identity();
    if !spec.names_source(source_name, source_id) {
        return -libc::ESTALE;
    }
    let staged_source_ids: Vec<u64> = spec.snap_seqs.iter().map(|(source, _)| *source).collect();
    let current_source_ids: Vec<u64> = source
        .snapshots()
        .iter()
        .map(|snapshot| snapshot.id)
        .collect();
    if staged_source_ids != current_source_ids {
        return -libc::ESTALE;
    }
    let geometry = match source.geometry(&mut spec_contexts, &src_id, spec.overlap, &spec.snap_seqs)
    {
        Ok(geometry) => geometry,
        Err(status) => return status,
    };
    if geometry.head_size != spec.overlap {
        return -libc::ESTALE;
    }
    let mut mapped_snapshots = Vec::new();
    if mapped_snapshots
        .try_reserve_exact(spec.snap_seqs.len())
        .is_err()
    {
        return -libc::ENOMEM;
    }
    for ((source_id, destination_id), (observed_source_id, size)) in
        spec.snap_seqs.iter().copied().zip(&geometry.snapshots)
    {
        if source_id != *observed_source_id {
            return -libc::ESTALE;
        }
        mapped_snapshots.push((source_id, destination_id, *size));
    }
    if ordinary {
        let Some(reader) = source.native() else {
            return -libc::EIO;
        };
        if let Err(status) =
            advance_ordinary_source(reader, &spec_contexts, &src_id, MIGRATION_STATE_EXECUTING)
        {
            return status;
        }
    }
    if spec.state == MIGRATION_STATE_PREPARED {
        spec.state = MIGRATION_STATE_EXECUTING;
        let status = set_migration_state(&mut spec_contexts, &ImageRef::by_id(&src_id), &spec);
        if status != 0 {
            return status;
        }
    }
    let status = spec_contexts.notify_image_update(&src_id);
    if status != 0 {
        return status;
    }

    let write_contexts = match spec_contexts.duplicate_metadata_pair() {
        Ok(contexts) => contexts,
        Err(error) => return context_errno(error),
    };
    let mut destination_writer =
        match crate::FlatImageWriter::open_migration_destination(write_contexts, &src_id) {
            Ok(writer) => writer,
            Err(refusal) => {
                return refusal.errno();
            }
        };
    let mut sequence = crate::image_api::AdminSequence::default();
    loop {
        if !destination_writer.has_exclusive_lock_feature() {
            break;
        }
        match destination_writer.try_acquire_managed_owner() {
            Ok(()) => break,
            Err(error) if error.waits_for_peer() => {
                let request_sequence = match sequence.get() {
                    Ok(sequence) => sequence,
                    Err(status) => return status,
                };
                // The destination writer has no managed-owner recovery to
                // take the lock over, so an owner refusal is the plain
                // `-EOPNOTSUPP` result here.
                let forwarded = crate::image_api::forward_admin_request(
                    destination_writer.admin_forwarding_resources(),
                    request_sequence,
                    rustyrbd::AdminOperation::Migrate,
                    "migration execute",
                    |offset, total| {
                        if let Some(callback) = progress.0 {
                            unsafe { callback(offset, total, progress.1) };
                        }
                    },
                )
                .status();
                if forwarded == 0 {
                    // The remote owner completed the import; release the
                    // local destination writer and return its close status.
                    return destination_writer.close();
                }
                if crate::image_api::forwarded_result_reselects(forwarded) {
                    // The remote attempt was interrupted; refresh the
                    // destination watch and reselect the owner before
                    // re-forwarding with the same reserved sequence.
                    if let Err(status) = destination_writer.refresh() {
                        if status == -crate::ERESTART {
                            continue;
                        }
                        let close_status = destination_writer.close();
                        return if status != 0 { status } else { close_status };
                    }
                    continue;
                }
                let close_status = destination_writer.close();
                return if forwarded != 0 {
                    forwarded
                } else {
                    close_status
                };
            }
            Err(error) => {
                let close_status = destination_writer.close();
                let status = error.status();
                return if status != 0 { status } else { close_status };
            }
        }
    }
    let writer = crate::writer_recovery::TemporaryWriter::new(destination_writer);
    let mut reads = source.read_session_with_head(&geometry, ImportSourceRevision::Head);
    let execute_status = writer.metadata_operation(
        |writer_mutex, operation_permit| {
            let destination = writer_mutex
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .migration_destination_geometry()?;
            let mut copy = writer_mutex
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .prepare_migration_history(
                    &mapped_snapshots,
                    geometry.head_size,
                    (destination.0, &destination.1),
                )?;
            loop {
                let result = copy.run(
                    |source_revision, offset, output| {
                        reads.read_revision(source_revision, offset, output)
                    },
                    |offset, total| match progress.0 {
                        Some(callback) => operation_permit
                            .progress(|| unsafe { callback(offset, total, progress.1) }),
                        None => 0,
                    },
                );
                match result {
                    Ok(()) => break,
                    Err(crate::flat_writer::MigrationHistoryError::Status(status)) => {
                        return Err(status);
                    }
                    Err(crate::flat_writer::MigrationHistoryError::Restart) => {}
                }
                // The former lane's write permit and ioctx are tied to
                // the expired owner registration. Drop them before
                // re-observing ownership; persisted per-object histories
                // let the fresh executor skip durable work and rebuild
                // maps from authoritative object state.
                drop(copy);
                copy = writer_mutex
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .prepare_migration_history(
                        &mapped_snapshots,
                        geometry.head_size,
                        (destination.0, &destination.1),
                    )?;
            }
            let mut owner = writer_mutex
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            let committed = owner.commit_migration_history(copy)?;
            committed.view_result()?;
            if ordinary {
                if owner.has_exclusive_lock_feature() {
                    owner.check_admin_owner()?;
                }
                advance_ordinary_source(
                    source.native().ok_or(-libc::EIO)?,
                    &spec_contexts,
                    &src_id,
                    MIGRATION_STATE_EXECUTED,
                )?;
            }
            let status = owner.commit_native_import_executed();
            if status != 0 {
                return Err(status);
            }
            Ok(committed)
        },
        || spec_contexts.notify_image_update(&src_id),
    );
    let close_status = writer.close();
    if execute_status != 0 {
        return execute_status;
    }
    if close_status != 0 {
        return close_status;
    }
    0
}

/// Run native import on the image context that already owns the destination.
/// The owner-side admin receiver retains its operation ticket and lock epoch
/// while this function copies each source revision through the ordinary writer.
#[cfg(feature = "experimental-write")]
pub(crate) fn execute_native_import_on_owner(
    writer: &std::sync::Mutex<crate::FlatImageWriter>,
    mut contexts: RadosContextPair,
    image_id: &[u8],
    expected_epoch: u64,
    progress: impl FnMut(u64, u64) -> c_int,
) -> Result<crate::flat_writer::CommittedUpdate, c_int> {
    {
        let mut owner = writer.lock().unwrap_or_else(|poison| poison.into_inner());
        if owner.operations_disabled() {
            return Err(-libc::EROFS);
        }
        if owner.managed_owner().epoch() != expected_epoch
            || owner.managed_owner().admin_admission() != Ok(true)
        {
            return Err(-crate::ERESTART);
        }
        owner.check_admin_owner()?;
    }
    let spec =
        read_migration_spec(&mut contexts, &ImageRef::by_id(image_id))?.ok_or(-libc::EINVAL)?;
    if spec.header_type != MIGRATION_HEADER_TYPE_DST || spec.state != MIGRATION_STATE_EXECUTING {
        return Err(-libc::EINVAL);
    }
    validate_migration_backing(&spec)?;
    let ordinary = spec.pool_id >= 0;
    let source = if ordinary {
        ImportSource::Native(NativeSourceReader::open_ordinary(
            &contexts, &spec, image_id, None,
        )?)
    } else {
        ImportSource::open_persisted(&contexts, &spec.source_spec, None, Some(spec.overlap))?
    };
    let (source_name, source_id) = source.identity();
    if !spec.names_source(source_name, source_id) {
        return Err(-libc::ESTALE);
    }
    let staged_ids: Vec<u64> = spec.snap_seqs.iter().map(|(id, _)| *id).collect();
    let current_ids: Vec<u64> = source
        .snapshots()
        .iter()
        .map(|snapshot| snapshot.id)
        .collect();
    if current_ids != staged_ids {
        return Err(-libc::ESTALE);
    }
    let geometry = source.geometry(&mut contexts, image_id, spec.overlap, &spec.snap_seqs)?;
    if geometry.head_size != spec.overlap {
        return Err(-libc::ESTALE);
    }
    let mut mapped_snapshots = Vec::new();
    mapped_snapshots
        .try_reserve_exact(spec.snap_seqs.len())
        .map_err(|_| -libc::ENOMEM)?;
    for ((source_id, destination_id), (observed_source_id, size)) in
        spec.snap_seqs.iter().copied().zip(&geometry.snapshots)
    {
        if source_id != *observed_source_id {
            return Err(-libc::ESTALE);
        }
        mapped_snapshots.push((source_id, destination_id, *size));
    }

    {
        let mut owner = writer.lock().unwrap_or_else(|poison| poison.into_inner());
        if owner.managed_owner().epoch() != expected_epoch
            || owner.managed_owner().admin_admission() != Ok(true)
        {
            return Err(-crate::ERESTART);
        }
        owner.check_admin_owner()?;
    }

    let destination = writer
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .migration_destination_geometry()?;
    let mut copy = writer
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .prepare_migration_history(
            &mapped_snapshots,
            geometry.head_size,
            (destination.0, &destination.1),
        )?;
    let mut reads = source.read_session_with_head(&geometry, ImportSourceRevision::Head);
    copy.run(
        |source_revision, offset, output| reads.read_revision(source_revision, offset, output),
        progress,
    )
    .map_err(crate::flat_writer::MigrationHistoryError::status)?;
    let committed = writer
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .commit_migration_history(copy)?;
    committed.view_result()?;

    // Persist EXECUTED through the retained owner lease. The migration set
    // state input is one state byte followed by a length-prefixed description.
    let status = {
        let mut owner = writer.lock().unwrap_or_else(|poison| poison.into_inner());
        if owner.managed_owner().epoch() != expected_epoch
            || owner.managed_owner().admin_admission() != Ok(true)
        {
            return Err(-crate::ERESTART);
        }
        if ordinary {
            owner.check_admin_owner()?;
            advance_ordinary_source(
                source.native().ok_or(-libc::EIO)?,
                &contexts,
                image_id,
                MIGRATION_STATE_EXECUTED,
            )?;
        }
        owner.commit_native_import_executed()
    };
    if status != 0 {
        return Err(status);
    }
    Ok(committed)
}

/// Materialize the source history that would be truncated by an owner-side
/// migration-destination shrink. The resize plan's retained permit and epoch are
/// checked by the history writer before and after each stage; this helper
/// never reacquires image ownership.
#[cfg(feature = "experimental-write")]
pub(crate) fn prepare_native_import_resize_on_owner(
    writer: &mut crate::FlatImageWriter,
    contexts: &RadosContextPair,
    image_id: &[u8],
    plan: &crate::flat_writer::ResizePlan,
) -> Result<(), c_int> {
    writer.validate_resize(plan)?;
    if plan.new_raw_size() >= plan.old_raw_size() {
        return Ok(());
    }
    let mut metadata_contexts = contexts.duplicate_metadata_pair().map_err(context_errno)?;
    let spec = read_migration_spec(&mut metadata_contexts, &ImageRef::by_id(image_id))?;
    let Some(spec) = spec else {
        return Ok(());
    };
    if spec.header_type != MIGRATION_HEADER_TYPE_DST {
        return Ok(());
    }
    if spec.state == MIGRATION_STATE_EXECUTED {
        return Ok(());
    }
    if !matches!(
        spec.state,
        MIGRATION_STATE_PREPARED | MIGRATION_STATE_EXECUTING
    ) {
        return Err(-libc::EROFS);
    }
    validate_migration_backing(&spec)?;
    let source = if spec.pool_id == -1 {
        ImportSource::open_persisted(contexts, &spec.source_spec, None, Some(spec.overlap))?
    } else {
        ImportSource::Native(NativeSourceReader::open_ordinary(
            contexts, &spec, image_id, None,
        )?)
    };
    let (source_name, source_id) = source.identity();
    if !spec.names_source(source_name, source_id) {
        return Err(-libc::ESTALE);
    }
    let geometry = source.geometry(
        &mut metadata_contexts,
        image_id,
        spec.overlap,
        &spec.snap_seqs,
    )?;
    if geometry.head_size != spec.overlap
        || geometry
            .snapshots
            .iter()
            .map(|(id, _)| *id)
            .collect::<Vec<_>>()
            != spec.snap_seqs.iter().map(|(id, _)| *id).collect::<Vec<_>>()
    {
        return Err(-libc::ESTALE);
    }
    writer.validate_resize(plan)?;
    let snapshots: Vec<_> = geometry
        .snapshots
        .iter()
        .zip(&spec.snap_seqs)
        .map(|((source, size), (_, destination))| (*source, *destination, *size))
        .collect();
    let destination = writer.migration_destination_geometry()?;
    let overlap = crate::FlatImageWriter::migration_effective_overlap(
        &snapshots,
        geometry.head_size,
        (destination.0, &destination.1),
    )?;
    let copy_length = plan
        .old_raw_size()
        .min(overlap)
        .saturating_sub(plan.new_raw_size());
    if copy_length == 0 {
        return Ok(());
    }
    let mut reads = source.read_session_with_head(&geometry, ImportSourceRevision::Head);
    writer.ensure_imported_range_retained(
        crate::flat_writer::ImportedRange {
            snapshots: &snapshots,
            head_size: geometry.head_size,
            destination: (destination.0, &destination.1),
            offset: plan.new_raw_size(),
            length: copy_length,
        },
        plan,
        |source_revision, logical, output| reads.read_revision(source_revision, logical, output),
    )
}

/// Abort a migration. The terminal destination removal is fenced.
///
/// # Safety
/// `io` is a live ioctx and `image_name` is NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_migration_abort(io: *mut c_void, image_name: *const c_char) -> c_int {
    unsafe { abort_impl(io, image_name, (None, ptr::null_mut())) }
}

/// Abort a migration with a progress callback. The terminal destination
/// removal is fenced.
///
/// # Safety
/// The pointer requirements of `rbd_migration_abort` apply, plus a live `cb`
/// callback or null and `cbdata` that stays valid for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_migration_abort_with_progress(
    io: *mut c_void,
    image_name: *const c_char,
    cb: Progress,
    cbdata: *mut c_void,
) -> c_int {
    unsafe { abort_impl(io, image_name, (cb, cbdata)) }
}

unsafe fn abort_impl(
    io: *mut c_void,
    image_name: *const c_char,
    progress: (Progress, *mut c_void),
) -> c_int {
    if io.is_null() || image_name.is_null() {
        return -libc::EINVAL;
    }
    let name = unsafe { CStr::from_ptr(image_name) };
    if name.to_bytes().is_empty() {
        return -libc::EINVAL;
    }
    let mut contexts = match unsafe { RadosContextPair::duplicate_from(io) } {
        Ok(contexts) => contexts,
        Err(error) => return context_errno(error),
    };
    let (pool_id, namespace) = contexts.metadata_location();
    let namespace = namespace.to_vec();
    abort_on_store(
        &mut contexts,
        pool_id,
        &namespace,
        name.to_bytes(),
        progress,
        veto_abort_endpoints,
    )
}

/// The abort state machine over a store (spec "Abort"): resolve, plan, then
/// the import-only or the paired stages. `fence` is B1 (source ownership) plus
/// B3 (destination watcher veto) before the first write; D4 is already part of
/// the planner's refusal.
fn abort_on_store<S: MigrationAbortStore>(
    store: &mut S,
    pool_id: i64,
    namespace: &[u8],
    name: &[u8],
    progress: (Progress, *mut c_void),
    fence: impl FnOnce(&mut S, &Observation) -> Result<(), i32>,
) -> c_int {
    let observation = match resolve_terminal_endpoints(
        store,
        pool_id,
        namespace,
        name,
        TerminalEndpoint::Abort,
    ) {
        Ok(observation) => observation,
        Err(status) => return status,
    };
    let plan = match rustyrbd::migration_terminal::plan(
        rustyrbd::migration_terminal::Terminal::Abort,
        &observation,
    ) {
        Ok(plan) => plan,
        Err(status) => return status,
    };
    if plan.is_empty() {
        return 0;
    }
    // Steps: the paired revert then the destination trim, or the import trim
    // alone (spec "Terminal progress callbacks").
    let steps = if observation.import_only() { 1 } else { 2 };
    let progress = AbortProgress {
        steps,
        callback: progress.0,
        data: progress.1,
    };
    let result = if observation.import_only() {
        execute_import_abort(store, &observation, &plan, &progress)
    } else if let Err(status) = fence(store, &observation) {
        Err(status)
    } else {
        execute_paired_abort(store, &observation, &plan, &progress)
    };
    match result {
        Ok(()) => 0,
        Err(status) => status,
    }
}

/// The mirror mode to restore on the source (B13): the destination record's
/// captured mode while it exists, else the D3 fallback from the source's
/// JOURNALING feature.
fn source_restore_mode(observation: &Observation) -> u8 {
    observation.destination.record.as_ref().map_or_else(
        || {
            if observation.source.journaling {
                MIRROR_MODE_JOURNAL
            } else {
                MIRROR_MODE_SNAPSHOT
            }
        },
        |record| record.mirror_image_mode,
    )
}

/// B10: restore the source name (spec "Abort", D2, V1-2).
///
/// Format 2: the MIGRATION trash entry must exist, be MIGRATION and be NORMAL or
/// RESTORING; the name's ID object must be absent or this image's (another ID is
/// `-EEXIST`), then the entry goes last so a re-run resolves the restored name.
/// Format 1: one TMAP SET, which is idempotent; there is no trash entry, ID
/// object or directory entry and no mirror restore (V1-4).
fn restore_source_name<S: MigrationAbortStore>(
    store: &mut S,
    observation: &Observation,
) -> Result<(), i32> {
    let image = &observation.source.image;
    if image.is_v1() {
        return store.source_relink(image);
    }
    let Some(entry) = &observation.trash else {
        return Err(-libc::ENOENT);
    };
    if entry.source != TRASH_SOURCE_MIGRATION || entry.id != image.id {
        return Err(-libc::ESTALE);
    }
    if entry.state != TRASH_STATE_NORMAL
        && entry.state != TRASH_STATE_RESTORING
        // D2: a MOVING entry whose source header carries no migration record is
        // an interrupted prepare Q2; restoring the name is its repair.
        && !(entry.state == TRASH_STATE_MOVING && observation.source.record.is_none())
    {
        return Err(-libc::EBUSY);
    }
    store.source_relink(image)?;
    // A JOURNALING source in a POOL-mode pool auto-enables image mirroring in
    // JOURNAL mode. Stock performs this best-effort and ignores its errors.
    if observation.source.journaling
        && store.pool_mirror_mode(image.pool_id)? == PoolMode::Pool
        && let Err(status) = store.mirror_enable(image, MIRROR_MODE_JOURNAL)
    {
        diag!("WARNING migration abort: mirror auto-enable failed ({status})");
    }
    // The entry goes last: a re-run then resolves the restored name (D2).
    store.trash_remove(image)?;
    Ok(())
}

/// Execute a paired (image-to-image) abort: B4-B13 in plan order.
///
/// D1: a failed revert stops the abort with its errno and leaves both records
/// ABORTING, so a re-run resumes at B4/B5. D9 is the planner's (a missing
/// boundary snapshot skips B5). B8 remembers the destination's group for B11;
/// stock keeps it in memory only (R7).
fn execute_paired_abort<S: MigrationAbortStore>(
    store: &mut S,
    observation: &Observation,
    plan: &Plan,
    progress: &AbortProgress,
) -> Result<(), i32> {
    let source = observation.source.image.clone();
    let destination = observation.destination.image.clone();
    let boundary = observation
        .destination
        .record
        .as_ref()
        .and_then(rustyrbd::migration_revert::revert_boundary);
    let mut remembered_group = observation.remembered_group.clone();
    for stage in plan.stages() {
        match stage {
            Stage::B4 => {
                store.set_record_state(&source, CLS_STATE_ABORTING, b"")?;
                store.set_record_state(&destination, CLS_STATE_ABORTING, b"")?;
            }
            Stage::B5 => {
                // The revert callback return is ignored (spec "Terminal
                // progress callbacks"); its errno stops the abort (D1).
                let mut step = progress.step(1);
                store.revert_data(&source, &destination, boundary, &mut |done, total| {
                    step(done, total);
                })?;
            }
            // B6: the reverse direction of the prepare relink.
            Stage::B6 => {
                crate::image_api::migration_children::relink_children(store, &destination, &source)?
            }
            Stage::B7 => {
                let mut ids: Vec<u64> = store
                    .snapshots(&destination)?
                    .into_iter()
                    .map(|snapshot| snapshot.id)
                    .collect();
                ids.sort_unstable();
                for id in ids {
                    store.remove_snapshot(&destination, id)?;
                }
            }
            Stage::B8 => {
                if let Some(group) = store.group_of(&destination)? {
                    remembered_group = Some(group);
                }
                store.group_remove_image(&destination)?;
            }
            Stage::B9 | Stage::D8RemoveDestination | Stage::D8RemoveIdentity => {
                // B9 removes the destination; D8 is the same removal for a
                // record-less destination of an interrupted prepare (a header
                // absent leaves only the identity objects to retire).
                let mut step = progress.step(2);
                store.remove_image(&destination, false, &mut step)?;
            }
            Stage::B10 => restore_source_name(store, observation)?,
            Stage::B11 => {
                let group = remembered_group.clone().ok_or(-libc::EINVAL)?;
                store.group_add_image(&group, &source)?;
            }
            Stage::B12 => store.remove_record(&source)?,
            Stage::B13 => {
                let mode = source_restore_mode(observation);
                store.mirror_enable(&source, mode)?;
            }
            _ => return Err(-libc::EOPNOTSUPP),
        }
        crate::migration_stop::stop_after(*stage)?;
    }
    Ok(())
}

/// The result of one operator recovery observation or run (spec R9a): the
/// durable pair before the first write and what each flag would execute, or
/// the errno that flag answers.
#[derive(Clone, Debug)]
pub struct MigrationRecovery {
    /// The observed pair.
    pub observation: Observation,
    /// `--keep-destination`: its stage list, or its refusal errno.
    pub keep_destination: Result<Plan, c_int>,
    /// `--keep-source`: its stage list, or its refusal errno.
    pub keep_source: Result<Plan, c_int>,
}

/// Resolve the operator recovery pair (spec R9a) without writing.
///
/// The named image may be either endpoint: a migrating source (named directly
/// or through its parked MIGRATION entry), or the ordinary destination. In the
/// second case the source is the pool's MIGRATION entry whose SRC record names
/// this image with state ABORTING (AC1) or - post-K3 - whose header object is
/// gone and whose parked name is the named one (AC2).
fn recover_observation<S: MigrationStoreRead>(
    store: &mut S,
    pool_id: i64,
    namespace: &[u8],
    name: &[u8],
) -> Result<Observation, i32> {
    // D10: NULL or empty names are refused, not dereferenced.
    if name.is_empty() {
        return Err(-libc::EINVAL);
    }
    let namespace = namespace.to_vec();
    // Step 1: the name, then this pool's MIGRATION trash (the D7 shape).
    let first_id = match store.directory_get(name)? {
        Some(id) => id,
        None => {
            store
                .trash_list()?
                .into_iter()
                .find(|entry| entry.source == TRASH_SOURCE_MIGRATION && entry.name == name.to_vec())
                .ok_or(-libc::ENOENT)?
                .id
        }
    };
    let first = ImageRef {
        format: ImageFormat::V2,
        pool_id,
        namespace: namespace.clone(),
        name: name.to_vec(),
        id: first_id,
    };
    if !store.header_present(&first)? {
        // Post-K3 (AC2) or an interrupted Q2: the planner decides which; the
        // other stages have nothing left to observe.
        return trash_only_observation(store, pool_id, first);
    }
    let first_features = store.image_features(&first)?;
    if first_features & FEATURE_MIGRATING != 0 {
        // The named image migrates: it is the source, or the destination of a
        // live migration (which the recovery refuses).
        let record = store.read_record(&first)?.ok_or(-libc::EINVAL)?;
        if record.header_type != HEADER_TYPE_SRC {
            return Err(-libc::EINVAL);
        }
        let source = endpoint_with_header(store, &first, first_features, Some(record.clone()))?;
        let peer = ImageRef {
            format: ImageFormat::V2,
            pool_id: record.pool_id,
            namespace: record.pool_namespace.clone(),
            name: record.image_name.clone(),
            id: record.image_id.clone(),
        };
        let destination = endpoint_identity_only(store, &peer)?;
        return build_observation(store, pool_id, Invocation::SourceName, source, destination);
    }
    // The named image is ordinary: find the R9 source among the pool's
    // MIGRATION entries by record identity, or (post-K3) by the parked name.
    for entry in store
        .trash_list()?
        .into_iter()
        .filter(|entry| entry.source == TRASH_SOURCE_MIGRATION)
    {
        if entry.id == first.id {
            continue;
        }
        let candidate = ImageRef {
            format: ImageFormat::V2,
            pool_id,
            namespace: namespace.clone(),
            name: entry.name.clone(),
            id: entry.id.clone(),
        };
        if !store.header_present(&candidate)? {
            // Post-K3 in the default same-name layout: only K3 retires a
            // MIGRATION-trashed header, and the entry keeps the name the
            // prepared destination was created with (D7's rule).
            if entry.name != first.name {
                continue;
            }
            let mut source = Endpoint::absent(candidate);
            source.identity_present = store.id_object_present(&source.image)?;
            let destination = endpoint_with_header(store, &first, first_features, None)?;
            return build_observation(
                store,
                pool_id,
                Invocation::DestinationName,
                source,
                destination,
            );
        }
        let features = store.image_features(&candidate)?;
        if features & FEATURE_MIGRATING == 0 {
            continue;
        }
        let Some(record) = store.read_record(&candidate)? else {
            continue;
        };
        if record.header_type != HEADER_TYPE_SRC
            || record.state != rustyrbd::migration_terminal::STATE_ABORTING
            || record.pool_id != first.pool_id
            || record.pool_namespace != first.namespace
            || record.image_id != first.id
        {
            continue;
        }
        let source = endpoint_with_header(store, &candidate, features, Some(record))?;
        let destination = endpoint_with_header(store, &first, first_features, None)?;
        return build_observation(
            store,
            pool_id,
            Invocation::DestinationName,
            source,
            destination,
        );
    }
    Err(-libc::EINVAL)
}

/// Observe both recovery plans without writing (spec R9a report mode).
fn recovery_report_on_store<S: MigrationStoreRead>(
    store: &mut S,
    pool_id: i64,
    namespace: &[u8],
    name: &[u8],
) -> Result<MigrationRecovery, c_int> {
    let observation = recover_observation(store, pool_id, namespace, name)?;
    let keep_destination = rustyrbd::migration_terminal::plan_recover(
        &observation,
        rustyrbd::migration_terminal::Recovery::KeepDestination,
    );
    let keep_source = rustyrbd::migration_terminal::plan_recover(
        &observation,
        rustyrbd::migration_terminal::Recovery::KeepSource,
    );
    Ok(MigrationRecovery {
        observation,
        keep_destination,
        keep_source,
    })
}

/// Execute one operator recovery (spec R9a): resolve, plan, fence, then run
/// the commit or abort stage list the planner chose. `fence` is the D5 source
/// veto for `KeepDestination` and the B1/B3 fence for `KeepSource`.
fn recover_on_store<S: MigrationAbortStore>(
    store: &mut S,
    pool_id: i64,
    namespace: &[u8],
    name: &[u8],
    recovery: rustyrbd::migration_terminal::Recovery,
    fence: impl FnOnce(&mut S, &Observation) -> Result<(), i32>,
) -> Result<MigrationRecovery, c_int> {
    let report = recovery_report_on_store(store, pool_id, namespace, name)?;
    let plan = match recovery {
        rustyrbd::migration_terminal::Recovery::KeepDestination => report.keep_destination.clone(),
        rustyrbd::migration_terminal::Recovery::KeepSource => report.keep_source.clone(),
    }?;
    if plan.is_empty() {
        return Ok(report);
    }
    fence(store, &report.observation)?;
    match recovery {
        rustyrbd::migration_terminal::Recovery::KeepDestination => {
            execute_paired_commit(store, &report.observation, &plan, (None, ptr::null_mut()))?
        }
        rustyrbd::migration_terminal::Recovery::KeepSource => {
            // The abort's two-step progress frame: no revert runs here, so only
            // the destination trim reports (spec "Terminal progress callbacks").
            let progress = AbortProgress {
                steps: 2,
                callback: None,
                data: ptr::null_mut(),
            };
            execute_paired_abort(store, &report.observation, &plan, &progress)?;
        }
    }
    Ok(report)
}

/// Observe the operator recovery state of `name` without writing anything
/// (spec R9a, OQ 177): both endpoints and both flags' errno. Never guesses.
pub fn migration_recovery_state(
    contexts: &mut RadosContextPair,
    name: &[u8],
) -> Result<MigrationRecovery, c_int> {
    let (pool_id, namespace) = contexts.metadata_location();
    let namespace = namespace.to_vec();
    recovery_report_on_store(contexts, pool_id, &namespace, name)
}

/// Execute the operator recovery of the R9 state (spec R9a, OQ 177):
/// `KeepDestination` finishes the commit, `KeepSource` finishes the abort.
/// The result carries the pre-write observation and both planner outcomes.
pub fn migration_recover(
    contexts: &mut RadosContextPair,
    name: &[u8],
    recovery: rustyrbd::migration_terminal::Recovery,
) -> Result<MigrationRecovery, c_int> {
    let (pool_id, namespace) = contexts.metadata_location();
    let namespace = namespace.to_vec();
    recover_on_store(
        contexts,
        pool_id,
        &namespace,
        name,
        recovery,
        |contexts, observation| match recovery {
            rustyrbd::migration_terminal::Recovery::KeepDestination => {
                veto_foreign_watchers(contexts, &observation.source.image)
            }
            rustyrbd::migration_terminal::Recovery::KeepSource => {
                veto_abort_endpoints(contexts, observation)
            }
        },
    )
}

/// Commit a migration. The terminal source removal is fenced.
///
/// # Safety
/// `io` is a live ioctx and `image_name` is NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_migration_commit(io: *mut c_void, image_name: *const c_char) -> c_int {
    unsafe { commit_impl(io, image_name, (None, ptr::null_mut())) }
}

/// Commit a migration with a progress callback. The terminal source removal
/// is fenced.
///
/// # Safety
/// The pointer requirements of `rbd_migration_commit` apply, plus a live `cb`
/// callback or null and `cbdata` that stays valid for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_migration_commit_with_progress(
    io: *mut c_void,
    image_name: *const c_char,
    cb: Progress,
    cbdata: *mut c_void,
) -> c_int {
    unsafe { commit_impl(io, image_name, (cb, cbdata)) }
}

unsafe fn commit_impl(
    io: *mut c_void,
    image_name: *const c_char,
    progress: (Progress, *mut c_void),
) -> c_int {
    if io.is_null() || image_name.is_null() {
        return -libc::EINVAL;
    }
    let name = unsafe { CStr::from_ptr(image_name) };
    if name.to_bytes().is_empty() {
        return -libc::EINVAL;
    }
    let mut contexts = match unsafe { RadosContextPair::duplicate_from(io) } {
        Ok(contexts) => contexts,
        Err(error) => return context_errno(error),
    };
    let (pool_id, namespace) = contexts.metadata_location();
    let namespace = namespace.to_vec();
    commit_on_store(
        &mut contexts,
        pool_id,
        &namespace,
        name.to_bytes(),
        progress,
        veto_endpoint,
    )
}

/// The commit state machine over a store (spec "Commit"): resolve, plan, then
/// the import-only or the paired stages. `veto` is D5 (source owner and
/// foreign-watcher veto before K1); the owner is released again because the
/// K3 removal lifecycle takes its own (the order the prepare trash move uses).
fn commit_on_store<S: MigrationCommitStore + MigrationImportStore>(
    store: &mut S,
    pool_id: i64,
    namespace: &[u8],
    name: &[u8],
    progress: (Progress, *mut c_void),
    veto: impl FnOnce(&mut S, &ImageRef) -> Result<(), i32>,
) -> c_int {
    let observation =
        match resolve_terminal_endpoints(store, pool_id, namespace, name, TerminalEndpoint::Commit)
        {
            Ok(observation) => observation,
            Err(status) => return status,
        };
    let plan = match rustyrbd::migration_terminal::plan(
        rustyrbd::migration_terminal::Terminal::Commit,
        &observation,
    ) {
        Ok(plan) => plan,
        Err(status) => return status,
    };
    if plan.is_empty() {
        return 0;
    }
    let result = if observation.import_only() {
        execute_import_commit(store, &observation, &plan)
    } else if plan.contains(Stage::K1)
        && let Err(status) = veto(store, &observation.source.image)
    {
        Err(status)
    } else {
        execute_paired_commit(store, &observation, &plan, progress)
    };
    match result {
        Ok(()) => 0,
        Err(status) => status,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "experimental-write")]
    fn test_spec(header_type: u8, state: u8) -> MigrationSpec {
        MigrationSpec {
            header_type,
            pool_id: 7,
            pool_namespace: b"ns".to_vec(),
            image_name: b"src".to_vec(),
            image_id: b"src1".to_vec(),
            snap_seqs: vec![],
            overlap: 4096,
            flatten: false,
            mirroring: false,
            state,
            state_description: Vec::new(),
            mirror_image_mode: MIRROR_IMAGE_MODE_JOURNAL,
            source_spec: Vec::new(),
        }
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn import_record_identity_binds_nothing_but_a_paired_record_does() {
        // Classic-prepared native import: pool -1, empty name and id.
        let mut import = test_spec(MIGRATION_HEADER_TYPE_DST, MIGRATION_STATE_PREPARED);
        import.pool_id = -1;
        import.image_name = Vec::new();
        import.image_id = Vec::new();
        assert!(import.names_source(b"src", b"src1"));
        // Written by this library: also accepted, even for another source.
        import.image_name = b"src".to_vec();
        import.image_id = b"src1".to_vec();
        assert!(import.names_source(b"src", b"src1"));
        // A paired record requires the exact recorded source.
        let paired = test_spec(MIGRATION_HEADER_TYPE_DST, MIGRATION_STATE_PREPARED);
        assert!(paired.names_source(b"src", b"src1"));
        assert!(!paired.names_source(b"src", b"other"));
        assert!(!paired.names_source(b"", b""));
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn source_fallback_ends_at_executed_and_never_serves_a_source_record() {
        for state in [
            MIGRATION_STATE_PREPARING,
            MIGRATION_STATE_PREPARED,
            MIGRATION_STATE_EXECUTING,
        ] {
            assert!(import_view_serves_reads(MIGRATION_HEADER_TYPE_DST, state));
            assert!(!import_view_serves_reads(MIGRATION_HEADER_TYPE_SRC, state));
        }
        // After execute (and after commit, which removes the record) a clone
        // child's chain reads the destination's own objects only.
        assert!(!import_view_serves_reads(
            MIGRATION_HEADER_TYPE_DST,
            MIGRATION_STATE_EXECUTED
        ));
        assert!(!import_view_serves_reads(
            MIGRATION_HEADER_TYPE_DST,
            MIGRATION_STATE_ABORTING
        ));
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn live_destination_is_only_dst_in_prepared_executing_aborting() {
        assert!(is_live_migration_destination(&test_spec(
            MIGRATION_HEADER_TYPE_DST,
            MIGRATION_STATE_PREPARED
        )));
        assert!(is_live_migration_destination(&test_spec(
            MIGRATION_HEADER_TYPE_DST,
            MIGRATION_STATE_EXECUTING
        )));
        assert!(is_live_migration_destination(&test_spec(
            MIGRATION_HEADER_TYPE_DST,
            MIGRATION_STATE_ABORTING
        )));
        // PREPARING, EXECUTED, ERROR and unknown states are not live.
        assert!(!is_live_migration_destination(&test_spec(
            MIGRATION_HEADER_TYPE_DST,
            MIGRATION_STATE_PREPARING
        )));
        assert!(!is_live_migration_destination(&test_spec(
            MIGRATION_HEADER_TYPE_DST,
            MIGRATION_STATE_EXECUTED
        )));
        assert!(!is_live_migration_destination(&test_spec(
            MIGRATION_HEADER_TYPE_DST,
            0
        )));
        assert!(!is_live_migration_destination(&test_spec(
            MIGRATION_HEADER_TYPE_DST,
            9
        )));
        // A source record is never a live destination.
        assert!(!is_live_migration_destination(&test_spec(
            MIGRATION_HEADER_TYPE_SRC,
            MIGRATION_STATE_PREPARED
        )));
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn mapped_ids_are_the_snap_seqs_targets_plus_the_earliest_local_snapshot() {
        let mut spec = test_spec(MIGRATION_HEADER_TYPE_DST, MIGRATION_STATE_PREPARED);
        spec.snap_seqs = vec![(11, 5), (22, 9)];
        let snap_context = rustyrbd::ImageSnapContext {
            sequence: 10,
            ids: vec![9, 5, 3],
        };
        let mapped = mapped_destination_ids(&spec, &snap_context);
        assert!(mapped.contains(&5));
        assert!(mapped.contains(&9));
        // The earliest local snapshot (smallest id) is the runtime NOSNAP mapping.
        assert!(mapped.contains(&3));
        assert_eq!(mapped.len(), 3);
    }

    #[test]
    fn import_source_type_detects_native_and_non_native() {
        assert!(is_native_import_source(
            b"{\"type\":\"native\",\"image_name\":\"s\",\"pool_id\":1,\"snap_id\":18446744073709551615}"
        )
        .unwrap());
        assert!(!is_native_import_source(b"{\"type\":\"raw\",\"image_name\":\"s\"}").unwrap());
        assert!(!is_native_import_source(b"{\"type\":\"qcow\",\"image_name\":\"s\"}").unwrap());
        assert_eq!(
            is_native_import_source(b"not json"),
            Err(rustyrbd::migration_source::EBADMSG)
        );
        assert_eq!(is_native_import_source(b"{}"), Err(-libc::EINVAL));
    }

    #[test]
    fn native_import_selected_view_size_is_separate_from_source_head_size() {
        let snapshots = vec![
            ImportSourceSnapshot {
                id: 10,
                name: b"middle".to_vec(),
                size: 2 * 1024 * 1024,
            },
            ImportSourceSnapshot {
                id: 20,
                name: b"newest".to_vec(),
                size: 3 * 1024 * 1024,
            },
        ];
        let selected = validate_native_source_selection(
            &snapshots,
            10,
            2 * 1024 * 1024,
            &NativeSnapshot::Name("middle".to_owned()),
        )
        .unwrap();
        let source_head_size = 4 * 1024 * 1024;

        assert_eq!(selected.size, 2 * 1024 * 1024);
        assert_ne!(selected.size, source_head_size);
        assert_eq!(
            validate_native_source_selection(
                &snapshots,
                10,
                source_head_size,
                &NativeSnapshot::Name("middle".to_owned()),
            )
            .unwrap_err(),
            -libc::ESTALE
        );
    }

    #[test]
    fn native_import_reads_selected_view_snapshots_and_head_by_distinct_revisions() {
        let snap_seqs = [(100, 11), (200, 21)];
        assert!(matches!(
            resolve_native_import_revision(MIGRATION_STATE_PREPARED, &snap_seqs, None),
            Ok(ImportSourceRevision::Selected)
        ));
        assert!(matches!(
            resolve_native_import_revision(MIGRATION_STATE_PREPARED, &snap_seqs, Some(21)),
            Ok(ImportSourceRevision::Snapshot(200))
        ));
        assert!(matches!(
            resolve_native_import_revision(MIGRATION_STATE_EXECUTING, &snap_seqs, None),
            Ok(ImportSourceRevision::Selected)
        ));
        assert!(matches!(
            resolve_native_import_revision(MIGRATION_STATE_PREPARED, &snap_seqs, Some(31)),
            Ok(ImportSourceRevision::Selected)
        ));
        assert!(matches!(
            resolve_native_import_revision(MIGRATION_STATE_EXECUTING, &snap_seqs, Some(31)),
            Ok(ImportSourceRevision::Selected)
        ));
        assert_eq!(
            resolve_native_import_revision(MIGRATION_STATE_PREPARED, &snap_seqs, Some(10))
                .unwrap_err(),
            -libc::ENOENT
        );
    }

    #[test]
    fn imported_read_proof_uses_requested_revision_boundary_and_real_snapset() {
        let snap_seqs = [(100, 11), (200, 21)];
        assert_eq!(
            required_import_sequence(&snap_seqs, ImportSourceRevision::Snapshot(100)),
            Ok(0)
        );
        assert_eq!(
            required_import_sequence(&snap_seqs, ImportSourceRevision::Snapshot(200)),
            Ok(11)
        );
        assert_eq!(
            required_import_sequence(&snap_seqs, ImportSourceRevision::Selected),
            Ok(21)
        );
        assert_eq!(
            required_import_sequence(&snap_seqs, ImportSourceRevision::Head),
            Ok(21)
        );
        assert_eq!(
            required_import_sequence(&snap_seqs, ImportSourceRevision::Snapshot(300)),
            Err(-libc::ESTALE)
        );
        assert!(!imported_revision_complete(0, false, 0));
        assert!(!imported_revision_complete(10, true, 11));
        assert!(imported_revision_complete(11, true, 11));
        assert!(imported_revision_complete(21, true, 11));
    }

    #[test]
    fn status_rejects_missing_arguments() {
        let mut slot = RbdImageMigrationStatus {
            source_pool_id: 0,
            source_pool_namespace: ptr::null_mut(),
            source_image_name: ptr::null_mut(),
            source_image_id: ptr::null_mut(),
            dest_pool_id: 0,
            dest_pool_namespace: ptr::null_mut(),
            dest_image_name: ptr::null_mut(),
            dest_image_id: ptr::null_mut(),
            state: 0,
            state_description: ptr::null_mut(),
        };
        assert_eq!(
            unsafe {
                rbd_migration_status(
                    ptr::null_mut(),
                    c"img".as_ptr(),
                    &mut slot,
                    std::mem::size_of::<RbdImageMigrationStatus>(),
                )
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_migration_status(
                    ptr::dangling_mut(),
                    ptr::null(),
                    &mut slot,
                    std::mem::size_of::<RbdImageMigrationStatus>(),
                )
            },
            -libc::EINVAL
        );
        // A wrong struct size reports -ERANGE before any pool access.
        assert_eq!(
            unsafe { rbd_migration_status(ptr::dangling_mut(), c"img".as_ptr(), &mut slot, 4,) },
            -libc::ERANGE
        );
    }

    #[test]
    fn status_cleanup_tolerates_null() {
        unsafe { rbd_migration_status_cleanup(ptr::null_mut()) };
    }

    #[test]
    fn selected_source_preserves_head_and_snapshot_identity() {
        assert_eq!(selected_source_snapshot(opwire::NOSNAP), None);
        assert_eq!(selected_source_snapshot(42), Some(42));
    }

    #[test]
    fn migration_order_rejects_unrepresentable_values_without_shifting() {
        assert_eq!(migration_object_order(None, 20), Ok((20, 1 << 20)));
        assert_eq!(migration_object_order(Some(22), 20), Ok((22, 1 << 22)));
        for value in [64, 255, 256, u64::MAX] {
            assert_eq!(migration_object_order(Some(value), 20), Err(-libc::EINVAL));
        }
        assert_eq!(migration_object_order(None, 64), Err(-libc::EINVAL));
    }

    #[test]
    fn prepare_rejects_null_inputs() {
        assert_eq!(
            unsafe {
                rbd_migration_prepare(
                    ptr::null_mut(),
                    c"img".as_ptr(),
                    ptr::dangling_mut(),
                    c"dest".as_ptr(),
                    ptr::null_mut(),
                )
            },
            -libc::EINVAL
        );
    }

    #[test]
    fn prepare_import_rejects_null_inputs() {
        assert_eq!(
            unsafe {
                rbd_migration_prepare_import(
                    ptr::null(),
                    ptr::dangling_mut(),
                    c"dest".as_ptr(),
                    ptr::null_mut(),
                )
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_migration_prepare_import(
                    ptr::null(),
                    ptr::dangling_mut(),
                    c"dest".as_ptr(),
                    ptr::null_mut(),
                )
            },
            -libc::EINVAL
        );
    }

    #[test]
    fn native_import_source_spec_requires_one_stable_selector_per_field() {
        let valid =
            br#"{"type":"native","image_name":"source","pool_name":"rbd","snap_name":"base"}"#;
        let parsed = parse_native_import_spec(valid).unwrap();
        assert_eq!(parsed.image_name, "source");
        assert_eq!(parsed.pool, NativePool::Name("rbd".to_owned()));
        assert_eq!(parsed.snapshot, NativeSnapshot::Name("base".to_owned()));
        assert!(parsed.cluster_name.is_none());

        assert_eq!(
            parse_native_import_spec(br#"{"type":"raw"}"#).unwrap_err(),
            -libc::ENOSYS
        );
        assert_eq!(
            parse_native_import_spec(br#"{"type":"native","image_name":"source","pool_name":"rbd","pool_id":1,"snap_name":"base"}"#).unwrap_err(),
            -libc::EINVAL
        );
        assert_eq!(
            parse_native_import_spec(br#"{"type":"native","image_name":"source","pool_name":"rbd","snap_name":"base","snap_id":7}"#).unwrap_err(),
            -libc::EINVAL
        );
        assert_eq!(
            parse_native_import_spec(br#"{"type":"native","image_name":"source","pool_name":"rbd","snap_name":"base","cluster_name":"a","mon_host":"b","key":"c"}"#).unwrap_err(),
            -libc::EINVAL
        );
        assert_eq!(parse_native_import_spec(b"{").unwrap_err(), -libc::EBADMSG);
    }

    #[test]
    fn native_import_source_spec_checks_identity_and_remote_pair() {
        let by_id = parse_native_import_spec(
            br#"{"type":"native","image_name":"","image_id":"stable-id","pool_id":"12","pool_namespace":"ns","snap_id":"9","mon_host":"mons","key":"secret","client_name":"client.reader"}"#,
        )
        .unwrap();
        assert_eq!(by_id.image_id.as_deref(), Some("stable-id"));
        assert_eq!(by_id.pool, NativePool::Id(12));
        assert_eq!(by_id.snapshot, NativeSnapshot::Id(9));
        assert_eq!(by_id.client_name.as_deref(), Some("client.reader"));
        assert!(parse_native_import_spec(
            br#"{"type":"native","image_name":"source","pool_name":"rbd","snap_name":"base","client_name":"client.reader"}"#
        )
        .is_err());
        assert!(parse_native_import_spec(
            br#"{"type":"native","image_name":"source","pool_name":"rbd","snap_name":"base","cluster_name":"cluster","client_name":"client.reader"}"#
        )
        .is_ok());
        assert!(parse_native_import_spec(
            br#"{"type":"native","image_name":"source","pool_name":"rbd","snap_name":"base","cluster_name":"cluster","client_name":"client."}"#
        )
        .is_ok());
        assert!(parse_native_import_spec(
            br#"{"type":"native","image_name":"source","pool_name":"rbd","snap_name":"base","cluster_name":"cluster","client_name":"unknown.reader"}"#
        )
        .is_err());
    }

    #[test]
    fn execute_rejects_null_inputs() {
        assert_eq!(
            unsafe { rbd_migration_execute(ptr::null_mut(), c"img".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_migration_execute_with_progress(
                    ptr::dangling_mut(),
                    ptr::null(),
                    None,
                    ptr::null_mut(),
                )
            },
            -libc::EINVAL
        );
    }

    #[test]
    fn abort_and_commit_reject_null_inputs() {
        assert_eq!(
            unsafe { rbd_migration_abort(ptr::null_mut(), c"img".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_migration_abort_with_progress(
                    ptr::dangling_mut(),
                    ptr::null(),
                    None,
                    ptr::null_mut(),
                )
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_migration_commit(ptr::null_mut(), c"img".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_migration_commit_with_progress(
                    ptr::dangling_mut(),
                    ptr::null(),
                    None,
                    ptr::null_mut(),
                )
            },
            -libc::EINVAL
        );
    }

    #[test]
    fn c_state_maps_the_pinned_values() {
        assert_eq!(c_state(0), STATE_ERROR);
        assert_eq!(c_state(1), STATE_PREPARING);
        assert_eq!(c_state(2), STATE_PREPARED);
        assert_eq!(c_state(3), STATE_EXECUTING);
        assert_eq!(c_state(4), STATE_EXECUTED);
        assert_eq!(c_state(5), STATE_ABORTING);
        assert_eq!(c_state(9), STATE_UNKNOWN);
    }
}

#[cfg(test)]
mod resolution_tests {
    use super::*;
    use rustyrbd::fault_plan::FaultPlan;
    use rustyrbd::migration_mem::MigrationMemStore;
    use rustyrbd::migration_store::{ChildRef, MigrationStore};
    use rustyrbd::migration_terminal::{
        ChildrenState, GroupRef, GroupState, Invocation, MIRROR_MODE_SNAPSHOT, NameMapping,
        Observation, PoolMode, STATE_ABORTING, STATE_EXECUTED, STATE_PREPARED, STATE_PREPARING,
        SnapshotSet, Stage, TRASH_SOURCE_MIGRATION, TRASH_STATE_MOVING, TRASH_STATE_NORMAL,
        Terminal, TrashEntry, plan,
    };
    use std::sync::Arc;

    const TEST_FEATURES: u64 = 1; // LAYERING

    fn mem_store() -> MigrationMemStore {
        MigrationMemStore::new(&Arc::new(FaultPlan::none()))
    }

    fn image(name: &[u8], id: &[u8]) -> ImageRef {
        ImageRef {
            format: ImageFormat::V2,
            pool_id: 7,
            namespace: Vec::new(),
            name: name.to_vec(),
            id: id.to_vec(),
        }
    }

    fn source() -> ImageRef {
        image(b"src", b"s")
    }

    fn destination() -> ImageRef {
        image(b"dst", b"d")
    }

    fn src_record(state: u8) -> MigrationRecord {
        MigrationRecord {
            header_type: HEADER_TYPE_SRC,
            pool_id: 7,
            pool_namespace: Vec::new(),
            image_name: b"dst".to_vec(),
            image_id: b"d".to_vec(),
            snap_seqs: BTreeMap::new(),
            overlap: 0,
            flatten: false,
            mirroring: false,
            state,
            state_description: Vec::new(),
            mirror_image_mode: 0,
            source_spec: Vec::new(),
        }
    }

    fn dst_record(state: u8) -> MigrationRecord {
        MigrationRecord {
            header_type: HEADER_TYPE_DST,
            pool_id: 7,
            pool_namespace: Vec::new(),
            image_name: b"src".to_vec(),
            image_id: b"s".to_vec(),
            snap_seqs: BTreeMap::new(),
            overlap: 0,
            flatten: false,
            mirroring: false,
            state,
            state_description: Vec::new(),
            mirror_image_mode: 0,
            source_spec: Vec::new(),
        }
    }

    fn trash_entry(id: &[u8], name: &[u8], state: u8) -> TrashEntry {
        TrashEntry {
            id: id.to_vec(),
            name: name.to_vec(),
            source: TRASH_SOURCE_MIGRATION,
            state,
        }
    }

    /// A paired migration in the given states, both named and recorded.
    fn paired(store: &mut MigrationMemStore, src_state: u8, dst_state: u8) {
        store.create_image(&source(), TEST_FEATURES).unwrap();
        store.create_image(&destination(), TEST_FEATURES).unwrap();
        store
            .write_record(&source(), &src_record(src_state))
            .unwrap();
        store
            .write_record(&destination(), &dst_record(dst_state))
            .unwrap();
    }

    fn resolve(
        store: &mut MigrationMemStore,
        name: &[u8],
        endpoint: TerminalEndpoint,
    ) -> Result<Observation, i32> {
        resolve_terminal_endpoints(store, 7, b"", name, endpoint)
    }

    #[test]
    fn resolve_d10_rejects_empty_names() {
        let mut store = mem_store();
        for endpoint in [
            TerminalEndpoint::Status,
            TerminalEndpoint::Execute,
            TerminalEndpoint::Commit,
            TerminalEndpoint::Abort,
        ] {
            assert_eq!(resolve(&mut store, b"", endpoint), Err(-libc::EINVAL));
        }
    }

    #[test]
    fn resolve_missing_name_is_enoent() {
        let mut store = mem_store();
        for endpoint in [
            TerminalEndpoint::Status,
            TerminalEndpoint::Execute,
            TerminalEndpoint::Commit,
            TerminalEndpoint::Abort,
        ] {
            assert_eq!(resolve(&mut store, b"ghost", endpoint), Err(-libc::ENOENT));
        }
    }

    #[test]
    fn resolve_ordinary_image_is_einval_for_every_endpoint() {
        let mut store = mem_store();
        store.create_image(&source(), TEST_FEATURES).unwrap();
        for endpoint in [
            TerminalEndpoint::Status,
            TerminalEndpoint::Execute,
            TerminalEndpoint::Commit,
            TerminalEndpoint::Abort,
        ] {
            assert_eq!(resolve(&mut store, b"src", endpoint), Err(-libc::EINVAL));
        }
    }

    #[test]
    fn resolve_paired_source_by_directory() {
        let mut store = mem_store();
        paired(&mut store, STATE_PREPARED, STATE_PREPARED);
        let obs = resolve(&mut store, b"src", TerminalEndpoint::Commit).unwrap();
        assert_eq!(obs.invocation, Invocation::SourceName);
        assert_eq!(obs.source.record.as_ref().unwrap().state, STATE_PREPARED);
        assert_eq!(
            obs.destination.record.as_ref().unwrap().state,
            STATE_PREPARED
        );
        assert!(obs.source.header_present);
        assert!(obs.destination.header_present);
        assert_eq!(obs.source.name_mapping, NameMapping::SelfId);
        assert_eq!(obs.destination.name_mapping, NameMapping::SelfId);
        assert!(obs.trash.is_none());
        assert_eq!(obs.group, GroupState::None);
        assert_eq!(obs.children, ChildrenState::None);
        assert_eq!(obs.source_pool_mode, PoolMode::Disabled);
        assert_eq!(obs.destination_pool_mode, PoolMode::Disabled);
    }

    #[test]
    fn resolve_paired_destination_by_directory() {
        let mut store = mem_store();
        paired(&mut store, STATE_PREPARED, STATE_PREPARED);
        let obs = resolve(&mut store, b"dst", TerminalEndpoint::Status).unwrap();
        assert_eq!(obs.invocation, Invocation::DestinationName);
        assert_eq!(obs.source.record.as_ref().unwrap().state, STATE_PREPARED);
        assert_eq!(
            obs.destination.record.as_ref().unwrap().state,
            STATE_PREPARED
        );
    }

    #[test]
    fn resolve_carries_the_source_migration_trash_entry() {
        let mut store = mem_store();
        paired(&mut store, STATE_PREPARING, STATE_PREPARING);
        store
            .trash_add(&trash_entry(b"s", b"src", TRASH_STATE_NORMAL))
            .unwrap();
        let obs = resolve(&mut store, b"src", TerminalEndpoint::Commit).unwrap();
        assert_eq!(obs.trash.as_ref().unwrap().id, b"s".to_vec());
    }

    #[test]
    fn resolve_aborting_destination_refuses_everything_except_abort() {
        let mut store = mem_store();
        paired(&mut store, STATE_ABORTING, STATE_ABORTING);
        for endpoint in [
            TerminalEndpoint::Status,
            TerminalEndpoint::Execute,
            TerminalEndpoint::Commit,
        ] {
            assert_eq!(resolve(&mut store, b"dst", endpoint), Err(-libc::EROFS));
        }
        let obs = resolve(&mut store, b"dst", TerminalEndpoint::Abort).unwrap();
        assert_eq!(obs.invocation, Invocation::DestinationName);
        assert_eq!(
            obs.destination.record.as_ref().unwrap().state,
            STATE_ABORTING
        );
    }

    #[test]
    fn resolve_import_destination_has_no_source() {
        let mut store = mem_store();
        store.create_image(&destination(), TEST_FEATURES).unwrap();
        let mut record = dst_record(STATE_PREPARED);
        record.pool_id = -1;
        record.image_name = Vec::new();
        record.image_id = Vec::new();
        record.source_spec = br#"{"type":"native"}"#.to_vec();
        store.write_record(&destination(), &record).unwrap();
        let obs = resolve(&mut store, b"dst", TerminalEndpoint::Commit).unwrap();
        assert!(obs.import_only());
        assert!(!obs.source.header_present);
        assert!(obs.source.record.is_none());
        assert!(obs.destination.header_present);
    }

    #[test]
    fn resolve_searches_the_migration_trash_for_an_unlinked_name() {
        let mut store = mem_store();
        paired(&mut store, STATE_PREPARING, STATE_PREPARING);
        store.directory_remove(b"src", b"s").unwrap();
        store
            .trash_add(&trash_entry(b"s", b"src", TRASH_STATE_NORMAL))
            .unwrap();
        let obs = resolve(&mut store, b"src", TerminalEndpoint::Commit).unwrap();
        assert_eq!(obs.invocation, Invocation::SourceName);
        assert_eq!(obs.source.image.id, b"s".to_vec());
        assert_eq!(obs.source.name_mapping, NameMapping::Absent);
        assert_eq!(obs.source.record.as_ref().unwrap().state, STATE_PREPARING);
    }

    #[test]
    fn resolve_accepts_a_moving_migration_trash_entry() {
        let mut store = mem_store();
        paired(&mut store, STATE_PREPARING, STATE_PREPARING);
        store.directory_remove(b"src", b"s").unwrap();
        store
            .trash_add(&trash_entry(b"s", b"src", TRASH_STATE_MOVING))
            .unwrap();
        let obs = resolve(&mut store, b"src", TerminalEndpoint::Commit).unwrap();
        assert_eq!(obs.invocation, Invocation::SourceName);
        assert_eq!(obs.trash.as_ref().unwrap().state, TRASH_STATE_MOVING);
    }

    #[test]
    fn resolve_ignores_non_migration_trash_entries() {
        let mut store = mem_store();
        let user_entry = TrashEntry {
            id: b"s".to_vec(),
            name: b"src".to_vec(),
            source: 0, // USER
            state: TRASH_STATE_NORMAL,
        };
        store.trash_add(&user_entry).unwrap();
        assert_eq!(
            resolve(&mut store, b"src", TerminalEndpoint::Commit),
            Err(-libc::ENOENT)
        );
    }

    #[test]
    fn resolve_trash_only_name_never_returns_a_null_handle() {
        let mut store = mem_store();
        store
            .trash_add(&trash_entry(b"s", b"src", TRASH_STATE_NORMAL))
            .unwrap();
        let obs = resolve(&mut store, b"src", TerminalEndpoint::Commit).unwrap();
        assert_eq!(obs.invocation, Invocation::TrashOnlyName);
        assert!(!obs.source.header_present);
        assert!(obs.source.record.is_none());
        assert!(!obs.destination.header_present);
        assert_eq!(obs.trash.as_ref().unwrap().id, b"s".to_vec());
        // The destination is the surviving copy; the source is never removed.
        assert_eq!(terminal_refusal(Terminal::Commit, &obs), -libc::ENOENT);
    }

    #[test]
    fn resolve_source_with_missing_destination_is_enoent_except_abort() {
        let mut store = mem_store();
        store.create_image(&source(), TEST_FEATURES).unwrap();
        store
            .write_record(&source(), &src_record(STATE_PREPARING))
            .unwrap();
        for endpoint in [
            TerminalEndpoint::Status,
            TerminalEndpoint::Execute,
            TerminalEndpoint::Commit,
        ] {
            assert_eq!(resolve(&mut store, b"src", endpoint), Err(-libc::ENOENT));
        }
        let obs = resolve(&mut store, b"src", TerminalEndpoint::Abort).unwrap();
        assert!(!obs.destination.header_present);
        assert!(obs.destination.record.is_none());
    }

    #[test]
    fn resolve_source_with_ordinary_destination_is_einval_except_abort() {
        let mut store = mem_store();
        store.create_image(&source(), TEST_FEATURES).unwrap();
        store.create_image(&destination(), TEST_FEATURES).unwrap();
        store
            .write_record(&source(), &src_record(STATE_PREPARING))
            .unwrap();
        for endpoint in [
            TerminalEndpoint::Status,
            TerminalEndpoint::Execute,
            TerminalEndpoint::Commit,
        ] {
            assert_eq!(resolve(&mut store, b"src", endpoint), Err(-libc::EINVAL));
        }
        // The abort keeps the destination identity only: no record read.
        let obs = resolve(&mut store, b"src", TerminalEndpoint::Abort).unwrap();
        assert!(obs.destination.header_present);
        assert!(obs.destination.record.is_none());
        assert!(obs.destination.identity_present);
    }

    #[test]
    fn resolve_destination_with_missing_source_is_enoent() {
        let mut store = mem_store();
        store.create_image(&destination(), TEST_FEATURES).unwrap();
        store
            .write_record(&destination(), &dst_record(STATE_PREPARING))
            .unwrap();
        for endpoint in [
            TerminalEndpoint::Status,
            TerminalEndpoint::Execute,
            TerminalEndpoint::Commit,
            TerminalEndpoint::Abort,
        ] {
            assert_eq!(resolve(&mut store, b"dst", endpoint), Err(-libc::ENOENT));
        }
    }

    #[test]
    fn resolve_destination_with_non_migrating_source_is_einval() {
        let mut store = mem_store();
        store.create_image(&source(), TEST_FEATURES).unwrap();
        store.create_image(&destination(), TEST_FEATURES).unwrap();
        store
            .write_record(&destination(), &dst_record(STATE_PREPARING))
            .unwrap();
        for endpoint in [
            TerminalEndpoint::Status,
            TerminalEndpoint::Execute,
            TerminalEndpoint::Commit,
            TerminalEndpoint::Abort,
        ] {
            assert_eq!(resolve(&mut store, b"dst", endpoint), Err(-libc::EINVAL));
        }
    }

    #[test]
    fn resolve_commit_resumes_a_post_k1_pair_from_the_trash() {
        let mut store = mem_store();
        // The destination took over the name and is ordinary (K1 ran).
        let dst_same_name = image(b"src", b"d");
        store.create_image(&dst_same_name, TEST_FEATURES).unwrap();
        // The source header survives in the MIGRATION trash, unlinked.
        let src_unlinked = image(b"src-old", b"s");
        store.create_image(&src_unlinked, TEST_FEATURES).unwrap();
        store.directory_remove(b"src-old", b"s").unwrap();
        store
            .write_record(&source(), &src_record(STATE_EXECUTED))
            .unwrap();
        store
            .trash_add(&trash_entry(b"s", b"src", TRASH_STATE_NORMAL))
            .unwrap();

        let obs = resolve(&mut store, b"src", TerminalEndpoint::Commit).unwrap();
        assert_eq!(obs.invocation, Invocation::SourceName);
        assert_eq!(obs.source.image.id, b"s".to_vec());
        assert_eq!(obs.source.record.as_ref().unwrap().state, STATE_EXECUTED);
        assert!(obs.destination.header_present);
        assert!(obs.destination.record.is_none());
        assert_eq!(obs.trash.as_ref().unwrap().id, b"s".to_vec());
        assert_eq!(terminal_refusal(Terminal::Commit, &obs), -libc::EOPNOTSUPP);

        // The other terminals see an ordinary image.
        for endpoint in [
            TerminalEndpoint::Status,
            TerminalEndpoint::Execute,
            TerminalEndpoint::Abort,
        ] {
            assert_eq!(resolve(&mut store, b"src", endpoint), Err(-libc::EINVAL));
        }
    }

    #[test]
    fn resolve_abort_of_an_interrupted_q2_restores_the_name_d2() {
        // Q2 part: the source name is unlinked into MIGRATION trash and the
        // header carries no record yet. Stock's trash restore refuses (R10);
        // own abort plans the name restore.
        let mut store = mem_store();
        store.create_image(&source(), TEST_FEATURES).unwrap();
        store.directory_remove(b"src", b"s").unwrap();
        store
            .trash_add(&trash_entry(b"s", b"src", TRASH_STATE_MOVING))
            .unwrap();
        let observation = resolve(&mut store, b"src", TerminalEndpoint::Abort).unwrap();
        assert_eq!(observation.invocation, Invocation::SourceName);
        assert!(observation.source.record.is_none());
        assert_eq!(
            observation.trash.as_ref().unwrap().state,
            TRASH_STATE_MOVING
        );
        assert_eq!(
            rustyrbd::migration_terminal::plan(Terminal::Abort, &observation)
                .unwrap()
                .stages(),
            &[Stage::B10]
        );
        // Status/execute/commit still see an image that is not migrating.
        for endpoint in [TerminalEndpoint::Status, TerminalEndpoint::Execute] {
            assert_eq!(resolve(&mut store, b"src", endpoint), Err(-libc::EINVAL));
        }
    }

    #[test]
    fn resolve_abort_of_a_recordless_destination_removes_it_d8() {
        // Q4/Q5: the destination holds the name without a record, the source
        // sits in MIGRATION trash with its PREPARING record.
        let mut store = mem_store();
        store.create_image(&source(), TEST_FEATURES).unwrap();
        store.directory_remove(b"src", b"s").unwrap();
        store.remove_id_object(&source()).unwrap();
        store
            .trash_add(&trash_entry(b"s", b"src", TRASH_STATE_NORMAL))
            .unwrap();
        store
            .write_record(&source(), &src_record(STATE_PREPARING))
            .unwrap();
        let destination = image(b"src", b"d");
        store.create_image(&destination, TEST_FEATURES).unwrap();

        let observation = resolve(&mut store, b"src", TerminalEndpoint::Abort).unwrap();
        assert_eq!(observation.invocation, Invocation::DestinationName);
        assert_eq!(observation.source.image.id, b"s".to_vec());
        assert_eq!(
            observation.source.record.as_ref().unwrap().state,
            STATE_PREPARING
        );
        assert!(observation.destination.header_present);
        assert!(observation.destination.record.is_none());
        let stages = rustyrbd::migration_terminal::plan(Terminal::Abort, &observation)
            .unwrap()
            .stages()
            .to_vec();
        // No captured mirroring (the pool mode is DISABLED), so no B13.
        assert_eq!(
            stages,
            vec![Stage::D8RemoveDestination, Stage::B10, Stage::B12]
        );
    }

    #[test]
    fn resolve_abort_of_a_recordless_destination_keeps_the_d4_refusals() {
        // An EXECUTED source (commit in progress) and an ABORTING source (R9)
        // stay refused before the first write.
        for state in [STATE_EXECUTED, STATE_ABORTING] {
            let mut store = mem_store();
            store.create_image(&source(), TEST_FEATURES).unwrap();
            store.directory_remove(b"src", b"s").unwrap();
            store.remove_id_object(&source()).unwrap();
            store
                .trash_add(&trash_entry(b"s", b"src", TRASH_STATE_NORMAL))
                .unwrap();
            store.write_record(&source(), &src_record(state)).unwrap();
            store
                .create_image(&image(b"src", b"d"), TEST_FEATURES)
                .unwrap();
            assert_eq!(
                resolve(&mut store, b"src", TerminalEndpoint::Abort),
                Err(-libc::EINVAL),
                "state {state}"
            );
        }
    }

    #[test]
    fn resolve_pair_that_no_longer_references_each_other_is_estale() {
        let mut store = mem_store();
        store.create_image(&source(), TEST_FEATURES).unwrap();
        store.create_image(&destination(), TEST_FEATURES).unwrap();
        // The source record names the destination, but the destination
        // record no longer names the source.
        store
            .write_record(&source(), &src_record(STATE_EXECUTED))
            .unwrap();
        let mut broken = dst_record(STATE_EXECUTED);
        broken.image_id = b"z".to_vec();
        store.write_record(&destination(), &broken).unwrap();
        let obs = resolve(&mut store, b"src", TerminalEndpoint::Commit).unwrap();
        assert_eq!(terminal_refusal(Terminal::Commit, &obs), rustyrbd::ESTALE);
        assert_eq!(terminal_refusal(Terminal::Abort, &obs), rustyrbd::ESTALE);
    }

    #[test]
    fn resolve_observes_the_destination_boundary_snapshot() {
        let mut store = mem_store();
        store.create_image(&source(), TEST_FEATURES).unwrap();
        store.create_image(&destination(), TEST_FEATURES).unwrap();
        let mut srec = src_record(STATE_PREPARED);
        let mut drec = dst_record(STATE_PREPARED);
        srec.snap_seqs.insert(100, 11);
        drec.snap_seqs.insert(100, 11);
        store.write_record(&source(), &srec).unwrap();
        store.write_record(&destination(), &drec).unwrap();
        store.add_snapshot(&destination(), 11, b"base").unwrap();

        let obs = resolve(&mut store, b"src", TerminalEndpoint::Abort).unwrap();
        assert!(obs.destination.boundary_present);
        assert_eq!(obs.destination.snapshots, SnapshotSet::UserOnly);
        let planned = plan(Terminal::Abort, &obs).unwrap();
        assert!(planned.contains(Stage::B5));

        // The boundary snapshot removed (B7) proves the revert completed (D9).
        store.remove_snapshot(&destination(), 11).unwrap();
        let obs = resolve(&mut store, b"src", TerminalEndpoint::Abort).unwrap();
        assert!(!obs.destination.boundary_present);
        let planned = plan(Terminal::Abort, &obs).unwrap();
        assert!(!planned.contains(Stage::B5));
        assert!(planned.contains(Stage::B9));
    }

    #[test]
    fn resolve_observes_mirror_group_and_pool_mode() {
        let mut store = mem_store();
        paired(&mut store, STATE_PREPARING, STATE_PREPARING);
        store.set_pool_mirror_mode(PoolMode::Image).unwrap();
        store
            .mirror_enable(&source(), MIRROR_MODE_SNAPSHOT)
            .unwrap();
        let group = GroupRef {
            pool_id: 7,
            group_id: b"g".to_vec(),
        };
        store.group_add_image(&group, &destination()).unwrap();
        let obs = resolve(&mut store, b"src", TerminalEndpoint::Commit).unwrap();
        assert_eq!(obs.source_pool_mode, PoolMode::Image);
        assert_eq!(obs.destination_pool_mode, PoolMode::Image);
        assert!(obs.source.mirror.record_present);
        assert!(obs.source.mirror.enabled);
        assert_eq!(obs.group, GroupState::Destination);
    }

    #[test]
    fn resolve_observes_the_child_relink_state() {
        let mut store = mem_store();
        let child = image(b"child", b"c");
        store.create_image(&source(), TEST_FEATURES).unwrap();
        store.create_image(&destination(), TEST_FEATURES).unwrap();
        store.create_image(&child, TEST_FEATURES).unwrap();
        let mut srec = src_record(STATE_PREPARED);
        let mut drec = dst_record(STATE_PREPARED);
        srec.snap_seqs.insert(100, 11);
        drec.snap_seqs.insert(100, 11);
        store.write_record(&source(), &srec).unwrap();
        store.write_record(&destination(), &drec).unwrap();
        store.add_snapshot(&source(), 100, b"base").unwrap();
        store.add_snapshot(&destination(), 11, b"base").unwrap();
        store.attach_child(&source(), 100, &child, 1 << 20).unwrap();

        let obs = resolve(&mut store, b"src", TerminalEndpoint::Commit).unwrap();
        assert_eq!(obs.children, ChildrenState::AtSource);

        store
            .relink_child(
                &ChildRef {
                    pool_id: child.pool_id,
                    namespace: child.namespace.clone(),
                    image_id: child.id.clone(),
                },
                &source(),
                100,
                &destination(),
                11,
            )
            .unwrap();
        let obs = resolve(&mut store, b"src", TerminalEndpoint::Commit).unwrap();
        assert_eq!(obs.children, ChildrenState::AtDestination);
    }

    #[test]
    fn terminal_refusal_maps_plans_to_errnos() {
        // A fresh executed pair still has commit stages.
        let mut store = mem_store();
        paired(&mut store, STATE_EXECUTED, STATE_EXECUTED);
        let obs = resolve(&mut store, b"src", TerminalEndpoint::Commit).unwrap();
        assert_eq!(terminal_refusal(Terminal::Commit, &obs), -libc::EOPNOTSUPP);

        // A not-yet-executed pair is refused.
        let mut fresh = mem_store();
        paired(&mut fresh, STATE_PREPARED, STATE_PREPARED);
        let obs = resolve(&mut fresh, b"src", TerminalEndpoint::Commit).unwrap();
        assert_eq!(terminal_refusal(Terminal::Commit, &obs), -libc::EINVAL);

        // An already-completed import abort succeeds.
        let obs = Observation {
            invocation: Invocation::DestinationName,
            source: Endpoint::absent(ImageRef::default()),
            destination: Endpoint::absent(ImageRef::default()),
            trash: None,
            group: GroupState::None,
            source_pool_mode: PoolMode::Disabled,
            destination_pool_mode: PoolMode::Disabled,
            children: ChildrenState::None,
            remembered_group: None,
            import: true,
        };
        assert_eq!(terminal_refusal(Terminal::Abort, &obs), 0);
    }
}

#[cfg(test)]
mod debug_tests {
    use super::*;

    #[test]
    fn import_spec_debug_hides_the_cephx_key() {
        let spec = parse_native_import_spec(
            br#"{"type":"native","image_name":"img","pool_name":"p","snap_name":"base","mon_host":"monitor","key":"TOPSECRETKEY"}"#,
        )
        .unwrap();
        let text = format!("{spec:?}");
        assert!(!text.contains("TOPSECRETKEY"), "{text}");
        assert!(text.contains("<redacted 12 bytes>"), "{text}");
    }
}

#[cfg(test)]
mod record_object_tests {
    use super::*;

    #[test]
    fn a_migration_record_follows_the_endpoint_format() {
        // The record lives on the image header object: `rbd_header.<id>` for a
        // format-2 endpoint and `<name>.rbd` for a format-1 one.
        assert_eq!(
            migration_record_object(&ImageRef::by_id(b"abcd"))
                .unwrap()
                .to_bytes(),
            b"rbd_header.abcd"
        );
        assert_eq!(
            migration_record_object(&ImageRef {
                name: b"img".to_vec(),
                format: ImageFormat::V1,
                ..Default::default()
            })
            .unwrap()
            .to_bytes(),
            b"img.rbd"
        );
        // A name with a NUL cannot form an object name.
        assert_eq!(
            migration_record_object(&ImageRef {
                name: b"a\0b".to_vec(),
                format: ImageFormat::V1,
                ..Default::default()
            }),
            Err(-libc::EINVAL)
        );
    }
}

#[cfg(test)]
mod import_terminal_tests {
    use super::*;
    use rustyrbd::fault_plan::FaultPlan;
    use rustyrbd::migration_mem::MigrationMemStore;
    use rustyrbd::migration_store::MigrationStore;
    use rustyrbd::migration_terminal::{
        GroupRef, MIRROR_MODE_JOURNAL, MIRROR_MODE_SNAPSHOT, STATE_EXECUTED, STATE_PREPARED,
        Terminal,
    };
    use std::sync::Arc;

    const TEST_FEATURES: u64 = 1; // LAYERING

    fn mem_store() -> MigrationMemStore {
        MigrationMemStore::new(&Arc::new(FaultPlan::none()))
    }

    fn destination() -> ImageRef {
        ImageRef {
            format: ImageFormat::V2,
            pool_id: 7,
            namespace: Vec::new(),
            name: b"dst".to_vec(),
            id: b"d".to_vec(),
        }
    }

    fn import_record(state: u8) -> MigrationRecord {
        MigrationRecord {
            header_type: HEADER_TYPE_DST,
            pool_id: -1,
            pool_namespace: Vec::new(),
            image_name: Vec::new(),
            image_id: Vec::new(),
            snap_seqs: BTreeMap::new(),
            overlap: 0,
            flatten: true,
            mirroring: false,
            state,
            state_description: Vec::new(),
            mirror_image_mode: MIRROR_MODE_JOURNAL,
            source_spec: br#"{"type":"raw","stream":{"type":"file","file_path":"/ext/src"}}"#
                .to_vec(),
        }
    }

    /// A named import destination whose record carries the external source.
    fn setup_import(store: &mut MigrationMemStore, state: u8) -> ImageRef {
        let destination = destination();
        store.create_image(&destination, TEST_FEATURES).unwrap();
        store
            .write_record(&destination, &import_record(state))
            .unwrap();
        destination
    }

    /// The full import commit flow over the store, mirroring `commit_impl`.
    fn import_commit(store: &mut MigrationMemStore) -> c_int {
        let observation =
            match resolve_terminal_endpoints(store, 7, b"", b"dst", TerminalEndpoint::Commit) {
                Ok(observation) => observation,
                Err(status) => return status,
            };
        let plan = match rustyrbd::migration_terminal::plan(Terminal::Commit, &observation) {
            Ok(plan) => plan,
            Err(status) => return status,
        };
        if plan.is_empty() {
            return 0;
        }
        if !observation.import_only() {
            return -libc::EOPNOTSUPP;
        }
        match execute_import_commit(store, &observation, &plan) {
            Ok(()) => 0,
            Err(status) => status,
        }
    }

    /// The full import abort flow over the store, mirroring `abort_impl`, with
    /// an optional progress sequence collector.
    unsafe extern "C" fn collect_progress(offset: u64, total: u64, data: *mut c_void) -> c_int {
        let sequence = unsafe { &mut *(data.cast::<Vec<(u64, u64)>>()) };
        sequence.push((offset, total));
        0
    }

    fn import_abort(
        store: &mut MigrationMemStore,
        sequence: Option<&mut Vec<(u64, u64)>>,
    ) -> c_int {
        let observation =
            match resolve_terminal_endpoints(store, 7, b"", b"dst", TerminalEndpoint::Abort) {
                Ok(observation) => observation,
                Err(status) => return status,
            };
        let plan = match rustyrbd::migration_terminal::plan(Terminal::Abort, &observation) {
            Ok(plan) => plan,
            Err(status) => return status,
        };
        if plan.is_empty() {
            return 0;
        }
        if !observation.import_only() {
            return -libc::EOPNOTSUPP;
        }
        let (callback, data) = match sequence {
            Some(sequence) => (
                Some(collect_progress as unsafe extern "C" fn(u64, u64, *mut c_void) -> c_int),
                sequence as *mut Vec<(u64, u64)> as *mut c_void,
            ),
            None => (None, ptr::null_mut()),
        };
        let progress = AbortProgress {
            steps: 1,
            callback,
            data,
        };
        match execute_import_abort(store, &observation, &plan, &progress) {
            Ok(()) => 0,
            Err(status) => status,
        }
    }

    fn assert_committed(store: &mut MigrationMemStore, destination: &ImageRef) {
        assert!(store.header_present(destination).unwrap());
        assert!(store.read_record(destination).unwrap().is_none());
        assert_eq!(
            store.image_features(destination).unwrap() & FEATURE_MIGRATING,
            0
        );
        // The external source identity is gone with the record, never written.
        assert!(store.reverts().is_empty());
    }

    fn assert_aborted(store: &mut MigrationMemStore, destination: &ImageRef) {
        assert!(!store.header_present(destination).unwrap());
        assert!(!store.id_object_present(destination).unwrap());
        assert_eq!(store.directory_get(b"dst").unwrap(), None);
        assert!(store.reverts().is_empty());
    }

    #[test]
    fn stepped_progress_reports_step_offsets_and_final_100() {
        assert_eq!(stepped_progress(1, 1, 0, 1), (0, 1));
        assert_eq!(stepped_progress(1, 1, 1, 1), (1, 1));
        // Paired: revert (step 1) re-scales to total*steps.
        assert_eq!(stepped_progress(1, 2, 0, 1), (0, 2));
        assert_eq!(stepped_progress(1, 2, 1, 1), (1, 2));
        // Paired: trim (step 2) offsets by one full step.
        assert_eq!(stepped_progress(2, 2, 0, 1), (1, 2));
        assert_eq!(stepped_progress(2, 2, 1, 1), (2, 2));
    }

    #[test]
    fn import_commit_runs_k1_and_leaves_an_ordinary_image() {
        let mut store = mem_store();
        let destination = setup_import(&mut store, STATE_EXECUTED);
        assert_eq!(import_commit(&mut store), 0);
        assert_committed(&mut store, &destination);
    }

    #[test]
    fn import_commit_with_captured_mirroring_runs_k5() {
        let mut store = mem_store();
        store.set_pool_mirror_mode(PoolMode::Image).unwrap();
        let destination = destination();
        store.create_image(&destination, TEST_FEATURES).unwrap();
        let mut record = import_record(STATE_EXECUTED);
        record.mirroring = true;
        record.mirror_image_mode = MIRROR_MODE_SNAPSHOT;
        store.write_record(&destination, &record).unwrap();

        assert_eq!(import_commit(&mut store), 0);
        assert_committed(&mut store, &destination);
        let mirror = store.mirror_state(&destination).unwrap();
        assert!(mirror.enabled);
        assert_eq!(mirror.mode, MIRROR_MODE_SNAPSHOT);
    }

    #[test]
    fn import_commit_crash_points_converge() {
        // K1 only: crash before K1, then resume; the completed run and the
        // post-K1 re-run both leave the destination ordinary.
        for k in 0..=1u64 {
            let setup = Arc::new(FaultPlan::none());
            let mut store = MigrationMemStore::new(&setup);
            let destination = setup_import(&mut store, STATE_EXECUTED);

            let crashing = Arc::new(FaultPlan::crash_after(k));
            let mut run = store.reopen(&crashing);
            let _ = import_commit(&mut run);

            let resume = Arc::new(FaultPlan::none());
            let mut run = store.reopen(&resume);
            let _ = import_commit(&mut run);
            assert_committed(&mut run, &destination);
        }
    }

    #[test]
    fn import_commit_with_mirroring_crash_points_converge() {
        // K1 then K5: every crash point re-runs to the ordinary, mirrored state.
        for k in 0..=2u64 {
            let setup = Arc::new(FaultPlan::none());
            let mut store = MigrationMemStore::new(&setup);
            store.set_pool_mirror_mode(PoolMode::Image).unwrap();
            let destination = destination();
            store.create_image(&destination, TEST_FEATURES).unwrap();
            let mut record = import_record(STATE_EXECUTED);
            record.mirroring = true;
            store.write_record(&destination, &record).unwrap();

            let crashing = Arc::new(FaultPlan::crash_after(k));
            let mut run = store.reopen(&crashing);
            let _ = import_commit(&mut run);

            let resume = Arc::new(FaultPlan::none());
            let mut run = store.reopen(&resume);
            let _ = import_commit(&mut run);
            assert_committed(&mut run, &destination);
        }
    }

    #[test]
    fn import_abort_runs_b4_and_b9_and_removes_the_destination() {
        let mut store = mem_store();
        let destination = setup_import(&mut store, STATE_PREPARED);
        assert_eq!(import_abort(&mut store, None), 0);
        assert_aborted(&mut store, &destination);
    }

    #[test]
    fn import_abort_with_snapshot_and_group_crash_points_converge() {
        for k in 0..=4u64 {
            let setup = Arc::new(FaultPlan::none());
            let mut store = MigrationMemStore::new(&setup);
            let destination = setup_import(&mut store, STATE_PREPARED);
            store.add_snapshot(&destination, 11, b"base").unwrap();
            store
                .group_add_image(
                    &GroupRef {
                        pool_id: 7,
                        group_id: b"g".to_vec(),
                    },
                    &destination,
                )
                .unwrap();

            let crashing = Arc::new(FaultPlan::crash_after(k));
            let mut run = store.reopen(&crashing);
            let _ = import_abort(&mut run, None);

            let resume = Arc::new(FaultPlan::none());
            let mut run = store.reopen(&resume);
            let _ = import_abort(&mut run, None);
            assert_aborted(&mut run, &destination);
        }
    }

    #[test]
    fn import_abort_crash_points_converge_without_snapshots() {
        for k in 0..=2u64 {
            let setup = Arc::new(FaultPlan::none());
            let mut store = MigrationMemStore::new(&setup);
            let destination = setup_import(&mut store, STATE_PREPARED);

            let crashing = Arc::new(FaultPlan::crash_after(k));
            let mut run = store.reopen(&crashing);
            let _ = import_abort(&mut run, None);

            let resume = Arc::new(FaultPlan::none());
            let mut run = store.reopen(&resume);
            let _ = import_abort(&mut run, None);
            assert_aborted(&mut run, &destination);
        }
    }

    #[test]
    fn import_abort_is_idempotent_once_done() {
        let mut store = mem_store();
        let destination = setup_import(&mut store, STATE_PREPARED);
        assert_eq!(import_abort(&mut store, None), 0);
        assert_aborted(&mut store, &destination);
        // A re-run finds the destination gone (the name no longer resolves)
        // and leaves the durable state unchanged.
        assert_eq!(import_abort(&mut store, None), -libc::ENOENT);
        assert_aborted(&mut store, &destination);
    }

    #[test]
    fn import_commit_never_invokes_progress() {
        // `execute_import_commit` has no progress parameter: the caller
        // callback is only forwarded to the source trim (K3), which an import
        // commit never reaches. This is structural, not runtime.
        let mut store = mem_store();
        setup_import(&mut store, STATE_EXECUTED);
        let observation =
            resolve_terminal_endpoints(&mut store, 7, b"", b"dst", TerminalEndpoint::Commit)
                .unwrap();
        let plan = rustyrbd::migration_terminal::plan(Terminal::Commit, &observation).unwrap();
        assert!(plan.stages().iter().all(|stage| *stage == Stage::K1));
        execute_import_commit(&mut store, &observation, &plan).unwrap();
    }

    #[test]
    fn import_abort_reports_the_stepped_trim_progress() {
        let mut store = mem_store();
        let mut sequence = Vec::new();
        setup_import(&mut store, STATE_PREPARED);
        assert_eq!(import_abort(&mut store, Some(&mut sequence)), 0);
        // One step (the destination trim): start then final 100%.
        assert_eq!(sequence, vec![(0, 1), (1, 1)]);
    }
}

#[cfg(test)]
mod paired_commit_tests {
    //! Paired commit crash-point tests over the in-memory fault store (ADR 0705
    //! S7): one crash point per durable mutation, invariants I1-I4 checked on
    //! the crashed state, then a re-run that must converge to the committed
    //! pair.

    use super::*;
    use rustyrbd::fault_plan::FaultPlan;
    use rustyrbd::migration_mem::MigrationMemStore;
    use rustyrbd::migration_store::{MigrationStore, MigrationStoreRead};
    use rustyrbd::migration_terminal::{
        MIRROR_MODE_JOURNAL, MIRROR_MODE_SNAPSHOT, STATE_EXECUTED, STATE_PREPARED,
        TRASH_STATE_NORMAL, Terminal,
    };
    use std::sync::Arc;

    const TEST_FEATURES: u64 = 1; // LAYERING

    fn mem_store() -> MigrationMemStore {
        MigrationMemStore::new(&Arc::new(FaultPlan::none()))
    }

    /// The prepared pair with the stock same-name layout: Q2 moved the source
    /// to MIGRATION trash and unlinked its name, Q4-Q8 created the destination
    /// under that name with the snapshot structure and both records.
    fn setup_pair(store: &mut MigrationMemStore, source_state: u8, destination_state: u8) {
        setup_pair_with(store, source_state, destination_state, None);
    }

    /// `mirroring` is the captured destination mirror mode, as Q6 stores it.
    fn setup_pair_with(
        store: &mut MigrationMemStore,
        source_state: u8,
        destination_state: u8,
        mirroring: Option<u8>,
    ) {
        let (source, destination) = pair();
        store.create_image(&source, TEST_FEATURES).unwrap();
        store.add_snapshot(&source, 100, b"one").unwrap();
        store.add_snapshot(&source, 200, b"two").unwrap();
        // Q2: the trash move unlinks the name and retires the ID object.
        store.directory_remove(b"src", b"s").unwrap();
        store.remove_id_object(&source).unwrap();
        store
            .trash_add(&rustyrbd::migration_terminal::TrashEntry {
                id: b"s".to_vec(),
                name: b"src".to_vec(),
                source: TRASH_SOURCE_MIGRATION,
                state: TRASH_STATE_NORMAL,
            })
            .unwrap();
        store.create_image(&destination, TEST_FEATURES).unwrap();
        store.add_snapshot(&destination, 11, b"one").unwrap();
        store.add_snapshot(&destination, 12, b"two").unwrap();
        let mut source_record = src_record(source_state);
        let mut destination_record = dst_record(destination_state);
        if let Some(mode) = mirroring {
            // Q3/Q6: the source record stores "a mirror record existed", the
            // destination record the captured mode.
            source_record.mirroring = true;
            destination_record.mirroring = true;
            destination_record.mirror_image_mode = mode;
        }
        store.write_record(&source, &source_record).unwrap();
        store
            .write_record(&destination, &destination_record)
            .unwrap();
    }

    fn pair() -> (ImageRef, ImageRef) {
        let source = ImageRef {
            format: ImageFormat::V2,
            pool_id: 7,
            namespace: Vec::new(),
            name: b"src".to_vec(),
            id: b"s".to_vec(),
        };
        let destination = ImageRef {
            format: ImageFormat::V2,
            pool_id: 7,
            namespace: Vec::new(),
            name: b"src".to_vec(),
            id: b"d".to_vec(),
        };
        (source, destination)
    }

    fn snap_seqs() -> BTreeMap<u64, u64> {
        BTreeMap::from([(100u64, 11u64), (200, 12)])
    }

    fn src_record(state: u8) -> MigrationRecord {
        MigrationRecord {
            header_type: HEADER_TYPE_SRC,
            pool_id: 7,
            pool_namespace: Vec::new(),
            image_name: b"src".to_vec(),
            image_id: b"d".to_vec(),
            snap_seqs: snap_seqs(),
            overlap: 2 << 20,
            flatten: false,
            mirroring: false,
            state,
            state_description: Vec::new(),
            mirror_image_mode: MIRROR_MODE_JOURNAL,
            source_spec: Vec::new(),
        }
    }

    fn dst_record(state: u8) -> MigrationRecord {
        MigrationRecord {
            header_type: HEADER_TYPE_DST,
            pool_id: 7,
            pool_namespace: Vec::new(),
            image_name: b"src".to_vec(),
            image_id: b"s".to_vec(),
            snap_seqs: snap_seqs(),
            overlap: 2 << 20,
            flatten: false,
            mirroring: false,
            state,
            state_description: Vec::new(),
            mirror_image_mode: MIRROR_MODE_JOURNAL,
            source_spec: Vec::new(),
        }
    }

    /// The commit flow of `commit_impl` over the store: resolve, plan, execute
    /// the paired stages. D5 (source ownership) is a RADOS-only pre-step and
    /// has no durable effect.
    fn paired_commit(store: &mut MigrationMemStore) -> c_int {
        paired_commit_named(store, b"src")
    }

    fn paired_commit_named(store: &mut MigrationMemStore, name: &[u8]) -> c_int {
        commit_on_store(store, 7, b"", name, (None, ptr::null_mut()), |_, _| Ok(()))
    }

    /// I1: source data is written only by the abort revert, so a commit never
    /// records one. I3/I4: the destination is never deleted or degraded by a
    /// commit stage. I2: the source is only removed after K1, so a missing
    /// source header implies the destination is already ordinary.
    fn assert_invariants(store: &mut MigrationMemStore, crash: u64) {
        let (source, destination) = pair();
        assert!(
            store.reverts().is_empty(),
            "I1: commit never writes source data (crash {crash})"
        );
        assert!(
            store.header_present(&destination).unwrap(),
            "I3: destination header survives (crash {crash})"
        );
        assert_eq!(
            store.directory_get(&destination.name).unwrap(),
            Some(destination.id.clone()),
            "I3: the destination keeps the name (crash {crash})"
        );
        let destination_snapshots = store.snapshots(&destination).unwrap();
        assert_eq!(
            destination_snapshots
                .iter()
                .map(|snapshot| snapshot.id)
                .collect::<Vec<_>>(),
            vec![11, 12],
            "I3: destination snapshots survive (crash {crash})"
        );
        if !store.header_present(&source).unwrap() {
            assert!(
                store.read_record(&destination).unwrap().is_none(),
                "I2: K3 only runs after K1 (crash {crash})"
            );
            assert_eq!(
                store.image_features(&destination).unwrap() & FEATURE_MIGRATING,
                0,
                "I2: the destination is ordinary when the source is gone (crash {crash})"
            );
        }
    }

    fn assert_committed(store: &mut MigrationMemStore) {
        let (source, destination) = pair();
        assert!(store.header_present(&destination).unwrap());
        assert!(store.read_record(&destination).unwrap().is_none());
        assert_eq!(
            store.image_features(&destination).unwrap() & FEATURE_MIGRATING,
            0
        );
        assert_eq!(
            store.directory_get(&destination.name).unwrap(),
            Some(destination.id.clone())
        );
        assert_eq!(store.snapshots(&destination).unwrap().len(), 2);
        // The source image, its identity and its MIGRATION entry are gone.
        assert!(!store.header_present(&source).unwrap());
        assert!(store.trash_list().unwrap().is_empty());
        assert!(store.reverts().is_empty());
    }

    #[test]
    fn paired_commit_runs_k1_k2_k3_k4() {
        let mut store = mem_store();
        setup_pair(&mut store, STATE_EXECUTED, STATE_EXECUTED);
        let before = store.plan().mutations();
        assert_eq!(paired_commit(&mut store), 0);
        // K1, K2 (two source snapshots, newest first), K3, K4.
        assert_eq!(store.plan().mutations() - before, 5);
        assert_committed(&mut store);
        // The committed pair is done: a re-run refuses like stock.
        assert_eq!(paired_commit(&mut store), -libc::EINVAL);
    }

    #[test]
    fn paired_commit_removes_source_snapshots_newest_first() {
        let mut store = mem_store();
        setup_pair(&mut store, STATE_EXECUTED, STATE_EXECUTED);
        assert_eq!(paired_commit(&mut store), 0);
        let (source, _) = pair();
        assert!(store.snapshots(&source).unwrap().is_empty());
    }

    #[test]
    fn paired_commit_restores_destination_mirroring_d6() {
        let mut store = mem_store();
        store.set_pool_mirror_mode(PoolMode::Image).unwrap();
        setup_pair_with(
            &mut store,
            STATE_EXECUTED,
            STATE_EXECUTED,
            Some(MIRROR_MODE_SNAPSHOT),
        );
        let (_, destination) = pair();

        assert_eq!(paired_commit(&mut store), 0);
        assert_committed(&mut store);
        let mirror = store.mirror_state(&destination).unwrap();
        assert!(mirror.enabled);
        assert_eq!(mirror.mode, MIRROR_MODE_SNAPSHOT);
    }

    #[test]
    fn paired_commit_crash_points_converge() {
        // K1, K2 x2, K3, K4: every mutation boundary, then a re-run.
        for k in 0..=5u64 {
            let setup = Arc::new(FaultPlan::none());
            let mut store = MigrationMemStore::new(&setup);
            setup_pair(&mut store, STATE_EXECUTED, STATE_EXECUTED);

            let crashing = Arc::new(FaultPlan::crash_after(k));
            let mut run = store.reopen(&crashing);
            let crashed = paired_commit(&mut run);
            assert_invariants(&mut run, k);

            let resume = Arc::new(FaultPlan::none());
            let mut run = store.reopen(&resume);
            let status = paired_commit(&mut run);
            if k < 5 {
                assert_eq!(status, 0, "resume after crash {k} (crashed: {crashed})");
            } else {
                // All five mutations ran: the re-run finds a committed pair.
                assert_eq!(status, -libc::EINVAL, "re-run after the last mutation");
            }
            assert_committed(&mut run);
        }
    }

    #[test]
    fn paired_commit_with_mirroring_crash_points_converge() {
        // D6 adds one mutation between K1 and K2.
        for k in 0..=6u64 {
            let setup = Arc::new(FaultPlan::none());
            let mut store = MigrationMemStore::new(&setup);
            store.set_pool_mirror_mode(PoolMode::Image).unwrap();
            setup_pair_with(
                &mut store,
                STATE_EXECUTED,
                STATE_EXECUTED,
                Some(MIRROR_MODE_SNAPSHOT),
            );
            let (_, destination) = pair();

            let crashing = Arc::new(FaultPlan::crash_after(k));
            let mut run = store.reopen(&crashing);
            let crashed = paired_commit(&mut run);
            assert_invariants(&mut run, k);
            // D7: a crash between K1 and D6 still restores the mirroring from
            // the source record's captured flag.
            if k == 1 {
                let plan = plan_commit_resume(&mut run);
                assert!(plan.contains(Stage::D6), "crash {k} resumes at D6");
            }

            let resume = Arc::new(FaultPlan::none());
            let mut run = store.reopen(&resume);
            let status = paired_commit(&mut run);
            if k < 6 {
                assert_eq!(status, 0, "resume after crash {k} (crashed: {crashed})");
            } else {
                assert_eq!(status, -libc::EINVAL, "re-run after the last mutation");
            }
            assert_committed(&mut run);
            let mirror = run.mirror_state(&destination).unwrap();
            assert!(mirror.enabled, "destination mirroring restored (crash {k})");
            assert_eq!(mirror.mode, MIRROR_MODE_SNAPSHOT);
        }
    }

    fn plan_commit_resume(store: &mut MigrationMemStore) -> Plan {
        let observation =
            resolve_terminal_endpoints(store, 7, b"", b"src", TerminalEndpoint::Commit).unwrap();
        rustyrbd::migration_terminal::plan(Terminal::Commit, &observation).unwrap()
    }

    #[test]
    fn paired_commit_k3_header_gone_cleans_the_entry_d7() {
        // The ADR row "K3 header gone": the source image is retired, its
        // MIGRATION entry survives. The re-run resolves it and only removes
        // the entry (K4).
        let mut store = mem_store();
        setup_pair(&mut store, STATE_EXECUTED, STATE_EXECUTED);
        let (source, destination) = pair();
        store.remove_record(&destination).unwrap();
        store.remove_image(&source, true, &mut |_, _| 0).unwrap();
        assert!(!store.header_present(&source).unwrap());
        assert_eq!(store.trash_list().unwrap().len(), 1);

        let plan = plan_commit_resume(&mut store);
        assert_eq!(plan.stages(), [Stage::K4].as_slice());
        assert_eq!(paired_commit(&mut store), 0);
        assert_committed(&mut store);
    }

    #[test]
    fn commit_by_source_name_uses_the_source_state_as_the_proof() {
        // Endpoint resolution step 5: commit by source name checks the SOURCE
        // state (I2), so a destination that still says EXECUTED cannot prove
        // the copy finished when the source says PREPARED.
        let mut store = mem_store();
        setup_distinct_names(&mut store, STATE_PREPARED, STATE_EXECUTED);
        let before = store.plan().mutations();
        assert_eq!(paired_commit_named(&mut store, b"src"), -libc::EINVAL);
        assert_eq!(store.plan().mutations(), before);
    }

    #[test]
    fn distinct_names_use_the_source_state_as_the_proof() {
        let mut store = mem_store();
        setup_distinct_names(&mut store, STATE_EXECUTED, STATE_PREPARED);
        assert_eq!(paired_commit_named(&mut store, b"src"), 0);
        let (source, destination) = distinct_pair();
        assert!(!store.header_present(&source).unwrap());
        assert!(store.header_present(&destination).unwrap());
        assert!(store.read_record(&destination).unwrap().is_none());
    }

    /// The same prepared pair with distinct names: the source stays reachable
    /// through its MIGRATION trash entry only, so commit resolves by source
    /// name and the destination by its own name.
    fn distinct_pair() -> (ImageRef, ImageRef) {
        let source = ImageRef {
            format: ImageFormat::V2,
            pool_id: 7,
            namespace: Vec::new(),
            name: b"src".to_vec(),
            id: b"s".to_vec(),
        };
        let destination = ImageRef {
            format: ImageFormat::V2,
            pool_id: 7,
            namespace: Vec::new(),
            name: b"dst".to_vec(),
            id: b"d".to_vec(),
        };
        (source, destination)
    }

    fn setup_distinct_names(
        store: &mut MigrationMemStore,
        source_state: u8,
        destination_state: u8,
    ) {
        let (source, destination) = distinct_pair();
        store.create_image(&source, TEST_FEATURES).unwrap();
        store.add_snapshot(&source, 100, b"one").unwrap();
        store.add_snapshot(&source, 200, b"two").unwrap();
        store.directory_remove(b"src", b"s").unwrap();
        store
            .trash_add(&rustyrbd::migration_terminal::TrashEntry {
                id: b"s".to_vec(),
                name: b"src".to_vec(),
                source: TRASH_SOURCE_MIGRATION,
                state: TRASH_STATE_NORMAL,
            })
            .unwrap();
        store.create_image(&destination, TEST_FEATURES).unwrap();
        store.add_snapshot(&destination, 11, b"one").unwrap();
        store.add_snapshot(&destination, 12, b"two").unwrap();
        let mut record = src_record(source_state);
        record.image_name = b"dst".to_vec();
        store.write_record(&source, &record).unwrap();
        store
            .write_record(&destination, &dst_record(destination_state))
            .unwrap();
    }

    #[test]
    fn paired_commit_refuses_a_pair_that_is_not_executed() {
        // Invoked by the same-name destination, K0 checks the DESTINATION
        // state (endpoint resolution step 5). The source state is the proof
        // only when the call names the source.
        for (source_state, destination_state) in [
            (STATE_EXECUTED, STATE_PREPARED),
            (STATE_EXECUTED, 1), // PREPARING
            (STATE_PREPARED, 1),
        ] {
            let mut store = mem_store();
            setup_pair(&mut store, source_state, destination_state);
            let before = store.plan().mutations();
            assert_eq!(paired_commit(&mut store), -libc::EINVAL);
            assert_eq!(store.plan().mutations(), before, "no mutation before K0");
        }
    }

    #[test]
    fn paired_commit_forwards_progress_only_to_k3() {
        unsafe extern "C" fn collect(offset: u64, total: u64, data: *mut c_void) -> c_int {
            let sequence = unsafe { &mut *(data.cast::<Vec<(u64, u64)>>()) };
            sequence.push((offset, total));
            0
        }
        let mut store = mem_store();
        setup_pair(&mut store, STATE_EXECUTED, STATE_EXECUTED);
        let observation =
            resolve_terminal_endpoints(&mut store, 7, b"", b"src", TerminalEndpoint::Commit)
                .unwrap();
        let plan = rustyrbd::migration_terminal::plan(Terminal::Commit, &observation).unwrap();
        let mut sequence = Vec::new();
        let callback: Progress = Some(collect);
        execute_paired_commit(
            &mut store,
            &observation,
            &plan,
            (
                callback,
                &mut sequence as *mut Vec<(u64, u64)> as *mut c_void,
            ),
        )
        .unwrap();
        // Only the K3 source trim, with stock's unshifted (object, count).
        assert_eq!(sequence, vec![(0u64, 1u64), (1, 1)]);
    }

    #[test]
    fn paired_commit_stops_when_the_progress_callback_fails() {
        unsafe extern "C" fn cancel(_offset: u64, _total: u64, _data: *mut c_void) -> c_int {
            -libc::ECANCELED
        }
        let mut store = mem_store();
        setup_pair(&mut store, STATE_EXECUTED, STATE_EXECUTED);
        let observation =
            resolve_terminal_endpoints(&mut store, 7, b"", b"src", TerminalEndpoint::Commit)
                .unwrap();
        let plan = rustyrbd::migration_terminal::plan(Terminal::Commit, &observation).unwrap();
        let status = execute_paired_commit(
            &mut store,
            &observation,
            &plan,
            (Some(cancel), ptr::null_mut()),
        );
        assert_eq!(status, Err(-libc::ECANCELED));
        // K1 and K2 already ran and the trim stopped mid-removal; the re-run
        // finishes from the durable state.
        let (_, destination) = pair();
        assert!(store.read_record(&destination).unwrap().is_none());
        let resume = Arc::new(FaultPlan::none());
        let mut run = store.reopen(&resume);
        assert_eq!(paired_commit(&mut run), 0);
        assert_committed(&mut run);
    }

    #[test]
    fn paired_abort_runs_the_full_stage_list() {
        // The planner's abort plan for a prepared pair is complete; S8/S9
        // execute it (see the paired_abort_tests module).
        let mut store = mem_store();
        setup_pair(&mut store, STATE_EXECUTED, STATE_EXECUTED);
        let observation =
            resolve_terminal_endpoints(&mut store, 7, b"", b"src", TerminalEndpoint::Abort)
                .unwrap();
        let plan = rustyrbd::migration_terminal::plan(Terminal::Abort, &observation).unwrap();
        assert_eq!(
            plan.stages(),
            [
                Stage::B4,
                Stage::B5,
                Stage::B7,
                Stage::B9,
                Stage::B10,
                Stage::B12
            ]
        );
    }
}

#[cfg(test)]
mod paired_abort_tests {
    //! Paired abort crash-point tests over the in-memory fault store (ADR 0705
    //! S8/S9): one crash point per durable mutation of B4-B13, then a re-run
    //! that must converge to the restored source. The revert is the store's
    //! opaque call, so the recorded boundary and the source state are asserted
    //! directly.

    use super::*;
    use rustyrbd::fault_plan::{CRASH_ERRNO, FaultPlan};
    use rustyrbd::migration_mem::MigrationMemStore;
    use rustyrbd::migration_store::{ChildRef, MigrationStore, MigrationStoreRead};
    use rustyrbd::migration_terminal::{
        GroupRef, MIRROR_MODE_JOURNAL, MIRROR_MODE_SNAPSHOT, STATE_ABORTING, STATE_EXECUTED,
        STATE_PREPARED, TRASH_STATE_NORMAL, Terminal,
    };
    use std::sync::Arc;

    const TEST_FEATURES: u64 = 1; // LAYERING

    fn mem_store() -> MigrationMemStore {
        MigrationMemStore::new(&Arc::new(FaultPlan::none()))
    }

    fn pair() -> (ImageRef, ImageRef) {
        let source = ImageRef {
            format: ImageFormat::V2,
            pool_id: 7,
            namespace: Vec::new(),
            name: b"src".to_vec(),
            id: b"s".to_vec(),
        };
        let destination = ImageRef {
            format: ImageFormat::V2,
            pool_id: 7,
            namespace: Vec::new(),
            name: b"src".to_vec(),
            id: b"d".to_vec(),
        };
        (source, destination)
    }

    fn child() -> ImageRef {
        ImageRef {
            format: ImageFormat::V2,
            pool_id: 7,
            namespace: Vec::new(),
            name: b"gamma".to_vec(),
            id: b"c".to_vec(),
        }
    }

    fn group() -> GroupRef {
        GroupRef {
            pool_id: 7,
            group_id: b"g1".to_vec(),
        }
    }

    fn snap_seqs() -> BTreeMap<u64, u64> {
        BTreeMap::from([(100u64, 11u64), (200, 12)])
    }

    fn src_record(state: u8) -> MigrationRecord {
        MigrationRecord {
            header_type: HEADER_TYPE_SRC,
            pool_id: 7,
            pool_namespace: Vec::new(),
            image_name: b"src".to_vec(),
            image_id: b"d".to_vec(),
            snap_seqs: BTreeMap::new(),
            overlap: 2 << 20,
            flatten: false,
            mirroring: false,
            state,
            state_description: Vec::new(),
            mirror_image_mode: MIRROR_MODE_JOURNAL,
            source_spec: Vec::new(),
        }
    }

    fn dst_record(state: u8) -> MigrationRecord {
        MigrationRecord {
            header_type: HEADER_TYPE_DST,
            pool_id: 7,
            pool_namespace: Vec::new(),
            image_name: b"src".to_vec(),
            image_id: b"s".to_vec(),
            snap_seqs: snap_seqs(),
            overlap: 2 << 20,
            flatten: false,
            mirroring: false,
            state,
            state_description: Vec::new(),
            mirror_image_mode: MIRROR_MODE_JOURNAL,
            source_spec: Vec::new(),
        }
    }

    /// The stock prepared pair: the source is in MIGRATION trash with its SRC
    /// record, the destination holds the name with its DST record and the two
    /// mapped snapshots.
    fn setup_pair(store: &mut MigrationMemStore, source_state: u8, destination_state: u8) {
        setup_pair_with(store, source_state, destination_state, None);
    }

    /// `mirroring` is the captured destination mirror mode, as Q6 stores it.
    fn setup_pair_with(
        store: &mut MigrationMemStore,
        source_state: u8,
        destination_state: u8,
        mirroring: Option<u8>,
    ) {
        setup_pair_features(
            store,
            source_state,
            destination_state,
            mirroring,
            TEST_FEATURES,
        );
    }

    /// The source header features decide the B10 auto-enable (JOURNALING).
    fn setup_pair_features(
        store: &mut MigrationMemStore,
        source_state: u8,
        destination_state: u8,
        mirroring: Option<u8>,
        source_features: u64,
    ) {
        let (source, destination) = pair();
        store.create_image(&source, source_features).unwrap();
        store.add_snapshot(&source, 100, b"one").unwrap();
        store.add_snapshot(&source, 200, b"two").unwrap();
        store.directory_remove(b"src", b"s").unwrap();
        store.remove_id_object(&source).unwrap();
        store
            .trash_add(&rustyrbd::migration_terminal::TrashEntry {
                id: b"s".to_vec(),
                name: b"src".to_vec(),
                source: TRASH_SOURCE_MIGRATION,
                state: TRASH_STATE_NORMAL,
            })
            .unwrap();
        store.create_image(&destination, TEST_FEATURES).unwrap();
        store.add_snapshot(&destination, 11, b"one").unwrap();
        store.add_snapshot(&destination, 12, b"two").unwrap();
        let mut source_record = src_record(source_state);
        let mut destination_record = dst_record(destination_state);
        if let Some(mode) = mirroring {
            source_record.mirroring = true;
            destination_record.mirroring = true;
            destination_record.mirror_image_mode = mode;
        }
        store.write_record(&source, &source_record).unwrap();
        store
            .write_record(&destination, &destination_record)
            .unwrap();
    }

    /// The abort flow of `abort_impl` over the store: resolve, plan, execute.
    /// B1/B3 are RADOS-only and have no durable effect.
    fn paired_abort(store: &mut MigrationMemStore) -> c_int {
        paired_abort_named(store, b"src")
    }

    fn paired_abort_named(store: &mut MigrationMemStore, name: &[u8]) -> c_int {
        abort_on_store(store, 7, b"", name, (None, ptr::null_mut()), |_, _| Ok(()))
    }

    /// I1: the only source-data write is the revert. I3: the destination is
    /// deleted only after the revert ran (or was skipped by D9, whose missing
    /// boundary proves completion).
    fn assert_invariants(store: &mut MigrationMemStore, crash: u64) {
        let (source, destination) = pair();
        if store.reverts().is_empty() && store.header_present(&source).unwrap() {
            let observation =
                resolve_terminal_endpoints(store, 7, b"", b"src", TerminalEndpoint::Abort);
            if let Ok(observation) = observation
                && let Ok(plan) = rustyrbd::migration_terminal::plan(Terminal::Abort, &observation)
                && plan.contains(Stage::B9)
            {
                assert!(
                    plan.position(Stage::B5).is_some() || !observation.destination.boundary_present,
                    "I3: B9 without a pending revert (crash {crash})"
                );
            }
        }
        if !store.header_present(&destination).unwrap() {
            // B9 already retired the destination: the source must be restored
            // or restorable, never deleted.
            assert!(
                store.header_present(&source).unwrap(),
                "I1: the source survives the destination (crash {crash})"
            );
        }
    }

    fn assert_aborted(store: &mut MigrationMemStore) {
        let (source, destination) = pair();
        // The source is ordinary again, under its name, with its snapshots.
        assert!(store.header_present(&source).unwrap());
        assert!(store.read_record(&source).unwrap().is_none());
        assert_eq!(
            store.image_features(&source).unwrap() & FEATURE_MIGRATING,
            0
        );
        assert_eq!(store.directory_get(b"src").unwrap(), Some(b"s".to_vec()));
        assert!(store.id_object_present(&source).unwrap());
        assert_eq!(
            store
                .snapshots(&source)
                .unwrap()
                .iter()
                .map(|snapshot| snapshot.id)
                .collect::<Vec<_>>(),
            vec![100, 200]
        );
        // The destination is gone, and so is its MIGRATION entry. (The
        // name-based `rbd_id.src` object exists again for the source, so only
        // the destination header proves its removal.)
        assert!(!store.header_present(&destination).unwrap());
        assert!(store.trash_list().unwrap().is_empty());
    }

    #[test]
    fn paired_abort_restores_the_source_and_removes_the_destination() {
        let mut store = mem_store();
        setup_pair(&mut store, STATE_EXECUTED, STATE_EXECUTED);
        let before = store.plan().mutations();
        assert_eq!(paired_abort(&mut store), 0);
        // B4 x2, B5, B7 x2, B9, B10 x4 (state, id object, directory, entry),
        // B12.
        assert_eq!(store.plan().mutations() - before, 11);
        assert_aborted(&mut store);
        // The revert used the destination boundary of the greatest source
        // snapshot (200 -> 12).
        let reverts = store.reverts();
        assert_eq!(reverts.len(), 1);
        assert_eq!(reverts[0].source, pair().0);
        assert_eq!(reverts[0].destination, pair().1);
        assert_eq!(reverts[0].boundary, Some(12));
        // The pair is done: a re-run refuses like stock.
        assert_eq!(paired_abort(&mut store), -libc::EINVAL);
    }

    /// The prepared pair with distinct names: the source is only reachable
    /// through its MIGRATION trash entry, the destination holds "dst".
    fn setup_distinct_names(store: &mut MigrationMemStore) {
        let (source, _) = pair();
        let destination = ImageRef {
            format: ImageFormat::V2,
            pool_id: 7,
            namespace: Vec::new(),
            name: b"dst".to_vec(),
            id: b"d".to_vec(),
        };
        store.create_image(&source, TEST_FEATURES).unwrap();
        store.add_snapshot(&source, 100, b"one").unwrap();
        store.add_snapshot(&source, 200, b"two").unwrap();
        store.directory_remove(b"src", b"s").unwrap();
        store.remove_id_object(&source).unwrap();
        store
            .trash_add(&rustyrbd::migration_terminal::TrashEntry {
                id: b"s".to_vec(),
                name: b"src".to_vec(),
                source: TRASH_SOURCE_MIGRATION,
                state: TRASH_STATE_NORMAL,
            })
            .unwrap();
        store.create_image(&destination, TEST_FEATURES).unwrap();
        store.add_snapshot(&destination, 11, b"one").unwrap();
        store.add_snapshot(&destination, 12, b"two").unwrap();
        let mut source_record = src_record(STATE_EXECUTED);
        source_record.image_name = b"dst".to_vec();
        store.write_record(&source, &source_record).unwrap();
        store
            .write_record(&destination, &dst_record(STATE_EXECUTED))
            .unwrap();
    }

    #[test]
    fn boundary_comes_from_the_destination_record() {
        // Stock's source record carries no snap map; the boundary is the
        // destination record's, and a source-record-only map must not be used.
        let mut store = mem_store();
        setup_pair(&mut store, STATE_EXECUTED, STATE_EXECUTED);
        let (source, _) = pair();
        assert!(
            store
                .read_record(&source)
                .unwrap()
                .unwrap()
                .snap_seqs
                .is_empty()
        );
        let observation =
            resolve_terminal_endpoints(&mut store, 7, b"", b"src", TerminalEndpoint::Abort)
                .unwrap();
        assert!(observation.destination.boundary_present);
        let plan = rustyrbd::migration_terminal::plan(Terminal::Abort, &observation).unwrap();
        assert!(plan.contains(Stage::B5), "{:?}", plan.stages());
        assert_eq!(paired_abort(&mut store), 0);
        assert_eq!(store.reverts()[0].boundary, Some(12));
        assert_aborted(&mut store);
    }

    #[test]
    fn paired_abort_resolves_the_same_pair_by_both_names() {
        for (name, invocation) in [
            (b"dst".as_slice(), Invocation::DestinationName),
            (b"src".as_slice(), Invocation::SourceName),
        ] {
            let mut store = mem_store();
            setup_distinct_names(&mut store);
            let observation =
                resolve_terminal_endpoints(&mut store, 7, b"", name, TerminalEndpoint::Abort)
                    .unwrap();
            assert_eq!(observation.invocation, invocation, "{name:?}");
            assert_eq!(paired_abort_named(&mut store, name), 0, "{name:?}");
            assert_aborted(&mut store);
            assert_eq!(
                store.directory_get(b"src").unwrap(),
                Some(b"s".to_vec()),
                "the source name is restored"
            );
            assert_eq!(store.directory_get(b"dst").unwrap(), None);
        }
    }

    #[test]
    fn paired_abort_skips_the_revert_when_the_boundary_is_gone_d9() {
        // B7 already removed the destination snapshots: the missing boundary
        // proves the revert completed, so a re-run deletes the destination
        // without a second revert.
        let mut store = mem_store();
        setup_pair(&mut store, STATE_ABORTING, STATE_ABORTING);
        let (_, destination) = pair();
        store.remove_snapshot(&destination, 11).unwrap();
        store.remove_snapshot(&destination, 12).unwrap();
        assert_eq!(paired_abort(&mut store), 0);
        assert!(store.reverts().is_empty());
        assert_aborted(&mut store);
    }

    #[test]
    fn paired_abort_keeps_aborting_when_the_revert_fails_d1() {
        let mut store = mem_store();
        setup_pair(&mut store, STATE_EXECUTED, STATE_EXECUTED);
        let (source, destination) = pair();
        store.set_revert_errno(Some(-libc::EIO));
        assert_eq!(paired_abort(&mut store), -libc::EIO);
        // B4 ran, B5 failed: both records are ABORTING and nothing is deleted.
        assert_eq!(
            store.read_record(&source).unwrap().unwrap().state,
            STATE_ABORTING
        );
        assert_eq!(
            store.read_record(&destination).unwrap().unwrap().state,
            STATE_ABORTING
        );
        assert!(store.header_present(&destination).unwrap());
        assert_eq!(store.snapshots(&destination).unwrap().len(), 2);
        assert_eq!(store.trash_list().unwrap().len(), 1);
        // The re-run retries the revert and finishes.
        store.set_revert_errno(None);
        assert_eq!(paired_abort(&mut store), 0);
        assert_aborted(&mut store);
        assert_eq!(store.reverts().len(), 1);
    }

    #[test]
    fn paired_abort_crash_points_converge() {
        let setup = Arc::new(FaultPlan::none());
        let mut store = MigrationMemStore::new(&setup);
        setup_pair(&mut store, STATE_EXECUTED, STATE_EXECUTED);
        let before = store.plan().mutations();
        assert_eq!(paired_abort(&mut store), 0);
        let mutations = store.plan().mutations() - before;
        assert_eq!(mutations, 11);

        for k in 0..=mutations {
            let setup = Arc::new(FaultPlan::none());
            let mut store = MigrationMemStore::new(&setup);
            setup_pair(&mut store, STATE_EXECUTED, STATE_EXECUTED);

            let crashing = Arc::new(FaultPlan::crash_after(k));
            let mut run = store.reopen(&crashing);
            let crashed = paired_abort(&mut run);
            assert_invariants(&mut run, k);

            let resume = Arc::new(FaultPlan::none());
            let mut run = store.reopen(&resume);
            let status = paired_abort(&mut run);
            if k < mutations {
                assert_eq!(status, 0, "resume after crash {k} (crashed: {crashed})");
                assert_eq!(
                    crashed, CRASH_ERRNO,
                    "crash {k} must stop at the fault plan"
                );
            } else {
                assert_eq!(status, -libc::EINVAL, "re-run after the last mutation");
            }
            assert_aborted(&mut run);
        }
    }

    #[test]
    fn paired_abort_restores_group_children_and_mirroring() {
        let mut store = mem_store();
        store.set_pool_mirror_mode(PoolMode::Image).unwrap();
        // Q6/Q7/Q9: the destination carries the captured mirror mode, the
        // group and the child registration.
        setup_pair_with(
            &mut store,
            STATE_EXECUTED,
            STATE_EXECUTED,
            Some(MIRROR_MODE_SNAPSHOT),
        );
        let (source, destination) = pair();
        store.group_add_image(&group(), &destination).unwrap();
        let child_image = child();
        store.create_image(&child_image, TEST_FEATURES).unwrap();
        store
            .attach_child(&destination, 11, &child_image, 1 << 20)
            .unwrap();

        assert_eq!(paired_abort(&mut store), 0);
        assert_aborted(&mut store);
        // B11: the source is back in the remembered group.
        assert_eq!(store.group_of(&source).unwrap(), Some(group()));
        // B13: the captured snapshot mode is restored.
        let mirror = store.mirror_state(&source).unwrap();
        assert!(mirror.enabled);
        assert_eq!(mirror.mode, MIRROR_MODE_SNAPSHOT);
        // B6: the child registration and parent reference point at the source
        // snapshot again, keeping the overlap.
        assert_eq!(
            store.children_of(&source, 100).unwrap(),
            vec![ChildRef {
                pool_id: 7,
                namespace: Vec::new(),
                image_id: b"c".to_vec(),
            }]
        );
        assert!(store.children_of(&destination, 11).unwrap().is_empty());
        let parent = store.parent_of(&child_image).unwrap().unwrap();
        assert_eq!(parent.image_id, b"s".to_vec());
        assert_eq!(parent.snap_id, 100);
        assert_eq!(store.parent_overlap(&child_image).unwrap(), 1 << 20);
    }

    #[test]
    fn paired_abort_group_children_and_mirroring_crash_points_converge() {
        let setup = Arc::new(FaultPlan::none());
        let mut store = MigrationMemStore::new(&setup);
        store.set_pool_mirror_mode(PoolMode::Image).unwrap();
        setup_pair_with(
            &mut store,
            STATE_EXECUTED,
            STATE_EXECUTED,
            Some(MIRROR_MODE_SNAPSHOT),
        );
        let (source, destination) = pair();
        store.group_add_image(&group(), &destination).unwrap();
        let child_image = child();
        store.create_image(&child_image, TEST_FEATURES).unwrap();
        store
            .attach_child(&destination, 11, &child_image, 1 << 20)
            .unwrap();
        let before = store.plan().mutations();
        assert_eq!(paired_abort(&mut store), 0);
        let mutations = store.plan().mutations() - before;

        for k in 0..=mutations {
            let setup = Arc::new(FaultPlan::none());
            let mut store = MigrationMemStore::new(&setup);
            store.set_pool_mirror_mode(PoolMode::Image).unwrap();
            setup_pair_with(
                &mut store,
                STATE_EXECUTED,
                STATE_EXECUTED,
                Some(MIRROR_MODE_SNAPSHOT),
            );
            store.group_add_image(&group(), &destination).unwrap();
            store.create_image(&child_image, TEST_FEATURES).unwrap();
            store
                .attach_child(&destination, 11, &child_image, 1 << 20)
                .unwrap();

            let crashing = Arc::new(FaultPlan::crash_after(k));
            let mut run = store.reopen(&crashing);
            let crashed = paired_abort(&mut run);
            assert_invariants(&mut run, k);
            // R7: the group identity is in memory between B8 and B11 only, so
            // a crash in that window loses it (stock behaviour).
            let group_known = run.group_of(&destination).ok().flatten().is_some()
                || run.group_of(&source).ok().flatten().is_some();

            // B12 removes the only durable proof that the pair is migrating:
            // a crash after it makes the name an ordinary image (-EINVAL), and
            // the pending B13 mirror restore is lost (R8/B12 row).
            let migrating = run.read_record(&source).unwrap().is_some();
            let resume = Arc::new(FaultPlan::none());
            let mut run = store.reopen(&resume);
            let status = paired_abort(&mut run);
            if k < mutations && migrating {
                assert_eq!(status, 0, "resume after crash {k} (crashed: {crashed})");
            } else {
                assert_eq!(status, -libc::EINVAL, "re-run after the last mutation");
            }
            assert_aborted(&mut run);
            assert_eq!(
                run.group_of(&source).unwrap(),
                group_known.then(group),
                "group restore follows the R7 window (crash {k})"
            );
            let mirror = run.mirror_state(&source).unwrap();
            if status == 0 || k == mutations {
                assert!(mirror.enabled, "source mirroring restored (crash {k})");
                assert_eq!(mirror.mode, MIRROR_MODE_SNAPSHOT);
            } else {
                // B12 removed the captured flag before B13 ran: the source is
                // ordinary and the mirror restore is lost (documented R8).
                assert!(!mirror.enabled, "B13 pending after B12 (crash {k})");
            }
            assert_eq!(
                run.parent_of(&child_image).unwrap().unwrap().image_id,
                b"s".to_vec(),
                "child relinked back (crash {k})"
            );
        }
    }

    /// `rbd feature JOURNALING`.
    const JOURNALING: u64 = 1 << 6;

    fn abort_observation(store: &mut MigrationMemStore) -> Observation {
        resolve_terminal_endpoints(store, 7, b"", b"src", TerminalEndpoint::Abort).unwrap()
    }

    /// B9: the destination is gone, so the name's ID object is free again.
    fn remove_destination_for_b10(store: &mut MigrationMemStore) {
        let (_, destination) = pair();
        store
            .remove_image(&destination, false, &mut |_, _| 0)
            .unwrap();
    }

    #[test]
    fn b10_auto_enables_journal_mode_mirroring_in_pool_mode() {
        // A JOURNALING source in a POOL-mode pool enables JOURNAL-mode image
        // mirroring in B10; B13 then finds it already enabled (one enable).
        let mut store = mem_store();
        store.set_pool_mirror_mode(PoolMode::Pool).unwrap();
        setup_pair_features(
            &mut store,
            STATE_EXECUTED,
            STATE_EXECUTED,
            None,
            TEST_FEATURES | JOURNALING,
        );
        let (source, _) = pair();
        assert_eq!(paired_abort(&mut store), 0);
        assert_aborted(&mut store);
        assert_eq!(store.mirror_enables(), [(source, MIRROR_MODE_JOURNAL)]);
    }

    #[test]
    fn a_failed_b10_mirror_auto_enable_is_ignored() {
        // Stock performs the auto-enable best-effort: its failure is logged and
        // B10 continues to the trash-entry removal.
        let mut store = mem_store();
        store.set_pool_mirror_mode(PoolMode::Pool).unwrap();
        setup_pair_features(
            &mut store,
            STATE_EXECUTED,
            STATE_EXECUTED,
            None,
            TEST_FEATURES | JOURNALING,
        );
        remove_destination_for_b10(&mut store);
        store.set_mirror_errno(Some(-libc::EIO));
        let observation = abort_observation(&mut store);
        assert_eq!(restore_source_name(&mut store, &observation), Ok(()));
        assert!(store.mirror_enables().is_empty());
    }

    #[test]
    fn b10_skips_the_mirror_auto_enable_without_journaling_or_pool_mode() {
        for (features, pool_mode) in [
            (TEST_FEATURES, PoolMode::Pool),
            (TEST_FEATURES | JOURNALING, PoolMode::Image),
        ] {
            let mut store = mem_store();
            store.set_pool_mirror_mode(pool_mode).unwrap();
            setup_pair_features(&mut store, STATE_EXECUTED, STATE_EXECUTED, None, features);
            remove_destination_for_b10(&mut store);
            let observation = abort_observation(&mut store);
            assert_eq!(restore_source_name(&mut store, &observation), Ok(()));
            assert!(
                store.mirror_enables().is_empty(),
                "features={features} pool={pool_mode:?}"
            );
        }
    }

    #[test]
    fn b10_resets_the_trash_entry_when_the_name_belongs_to_another_id() {
        let mut store = mem_store();
        setup_pair(&mut store, STATE_EXECUTED, STATE_EXECUTED);
        remove_destination_for_b10(&mut store);
        // Another image already owns the name's ID object.
        store
            .create_image(
                &ImageRef {
                    format: ImageFormat::V2,
                    pool_id: 7,
                    namespace: Vec::new(),
                    name: b"src".to_vec(),
                    id: b"x".to_vec(),
                },
                TEST_FEATURES,
            )
            .unwrap();
        store.directory_remove(b"src", b"x").unwrap();
        let observation = abort_observation(&mut store);
        assert_eq!(
            restore_source_name(&mut store, &observation),
            Err(-libc::EEXIST)
        );
        assert_eq!(store.trash_list().unwrap()[0].state, TRASH_STATE_NORMAL);
    }

    #[test]
    fn b13_is_idempotent_and_a_rerun_does_not_enable_twice() {
        // Durable state after a crash right after B13's enable: the source is
        // ABORTING, the destination is gone, the name is restored, and
        // mirroring is already enabled in the captured mode.
        let mut store = mem_store();
        store.set_pool_mirror_mode(PoolMode::Pool).unwrap();
        setup_pair_features(
            &mut store,
            STATE_ABORTING,
            STATE_ABORTING,
            Some(MIRROR_MODE_JOURNAL),
            TEST_FEATURES | JOURNALING,
        );
        let (source, destination) = pair();
        store.remove_snapshot(&destination, 11).unwrap();
        store.remove_snapshot(&destination, 12).unwrap();
        store
            .remove_image(&destination, false, &mut |_, _| 0)
            .unwrap();
        store.source_relink(&source).unwrap();
        store.trash_remove(&source).unwrap();
        store.mirror_enable(&source, MIRROR_MODE_JOURNAL).unwrap();
        assert_eq!(
            store.mirror_enables(),
            [(source.clone(), MIRROR_MODE_JOURNAL)]
        );

        // The store itself is idempotent and refuses another mode.
        assert_eq!(store.mirror_enable(&source, MIRROR_MODE_JOURNAL), Ok(()));
        assert_eq!(
            store.mirror_enable(&source, MIRROR_MODE_SNAPSHOT),
            Err(-libc::EINVAL)
        );
        assert_eq!(store.mirror_enables().len(), 1);

        // A re-run finds the mirroring already restored: B12 only, no second
        // enable, no error.
        let resume = Arc::new(FaultPlan::none());
        let mut run = store.reopen(&resume);
        assert_eq!(paired_abort(&mut run), 0);
        assert!(run.mirror_enables().is_empty());
        assert!(run.read_record(&source).unwrap().is_none());
    }

    #[test]
    fn paired_abort_reports_the_stepped_revert_and_trim_progress() {
        unsafe extern "C" fn collect(offset: u64, total: u64, data: *mut c_void) -> c_int {
            let sequence = unsafe { &mut *(data.cast::<Vec<(u64, u64)>>()) };
            sequence.push((offset, total));
            0
        }
        let mut store = mem_store();
        setup_pair(&mut store, STATE_EXECUTED, STATE_EXECUTED);
        let mut sequence = Vec::new();
        let status = abort_on_store(
            &mut store,
            7,
            b"",
            b"src",
            (
                Some(collect),
                &mut sequence as *mut Vec<(u64, u64)> as *mut c_void,
            ),
            |_, _| Ok(()),
        );
        assert_eq!(status, 0);
        // Step 1 (revert) reports (0,2),(1,2); step 2 (trim) offsets by one
        // total: (1,2),(2,2).
        assert_eq!(sequence, vec![(0u64, 2u64), (1, 2), (1, 2), (2, 2)]);
    }

    #[test]
    fn paired_abort_ignores_the_revert_callback_return() {
        unsafe extern "C" fn cancel(_offset: u64, _total: u64, _data: *mut c_void) -> c_int {
            -libc::ECANCELED
        }
        // The revert callback return is ignored; the trim callback return fails
        // the removal, so the abort returns the trim status.
        let mut store = mem_store();
        setup_pair(&mut store, STATE_EXECUTED, STATE_EXECUTED);
        let status = abort_on_store(
            &mut store,
            7,
            b"",
            b"src",
            (Some(cancel), ptr::null_mut()),
            |_, _| Ok(()),
        );
        assert_eq!(status, -libc::ECANCELED);
        // B4/B5/B7 ran; B9's trim stopped after the destination was retired,
        // so the re-run continues from B10 and skips the revert (D9).
        let resume = Arc::new(FaultPlan::none());
        let mut run = store.reopen(&resume);
        assert_eq!(paired_abort(&mut run), 0);
        assert_aborted(&mut run);
        assert!(run.reverts().is_empty(), "D9 skips the completed revert");
    }

    #[test]
    fn paired_abort_refuses_before_the_first_write_d4() {
        // A record-less destination with an EXECUTED source is a commit in
        // progress (D4): -EINVAL and no mutation.
        let mut store = mem_store();
        setup_pair(&mut store, STATE_EXECUTED, STATE_EXECUTED);
        let (_, destination) = pair();
        store.remove_record(&destination).unwrap();
        let before = store.plan().mutations();
        assert_eq!(paired_abort(&mut store), -libc::EINVAL);
        assert_eq!(store.plan().mutations(), before);
        assert!(store.reverts().is_empty());
    }

    #[test]
    fn paired_abort_refuses_a_prepared_pair_that_never_executed() {
        // Abort is legal in every pre-execute state (PREPARED included): it
        // reverts the destination delta (none) and restores the source.
        let mut store = mem_store();
        setup_pair(&mut store, STATE_PREPARED, STATE_PREPARED);
        assert_eq!(paired_abort(&mut store), 0);
        assert_aborted(&mut store);
        assert_eq!(store.reverts().len(), 1);
    }
}
#[cfg(test)]
mod paired_prepare_tests {
    //! Paired prepare over the in-memory fault store (ADR 0705 S6): one crash
    //! point per durable mutation of Q1-Q9, a resume by own compensation for
    //! each, and one refused mutation per stage that must leave the source
    //! intact and be compensated (D8).

    use super::*;
    use rustyrbd::fault_plan::{CRASH_ERRNO, FaultPlan};
    use rustyrbd::migration_mem::MigrationMemStore;
    use rustyrbd::migration_store::{ChildRef, DestinationImage, MigrationStoreRead};
    use rustyrbd::migration_terminal::{
        GroupRef, MIRROR_MODE_SNAPSHOT, STATE_PREPARED, TRASH_SOURCE_MIGRATION, TRASH_STATE_NORMAL,
        Terminal,
    };
    use std::sync::Arc;

    const TEST_FEATURES: u64 = 1; // LAYERING
    const SOURCE_SIZE: u64 = 4 << 20;

    fn source() -> ImageRef {
        ImageRef {
            format: ImageFormat::V2,
            pool_id: 7,
            namespace: Vec::new(),
            name: b"src".to_vec(),
            id: b"s".to_vec(),
        }
    }

    /// The default destination: the source name in the same pool (spec: an
    /// empty destination name means the source name).
    fn destination() -> ImageRef {
        ImageRef {
            format: ImageFormat::V2,
            pool_id: 7,
            namespace: Vec::new(),
            name: b"src".to_vec(),
            id: b"d".to_vec(),
        }
    }

    fn group() -> GroupRef {
        GroupRef {
            pool_id: 7,
            group_id: b"g1".to_vec(),
        }
    }

    fn request() -> PrepareRequest {
        PrepareRequest {
            geometry: DestinationImage {
                id: b"d".to_vec(),
                size: SOURCE_SIZE,
                features: TEST_FEATURES,
                order: 22,
                stripe_unit: 1 << 22,
                stripe_count: 1,
                data_pool: None,
            },
            parent: None,
            parent_overlap: 0,
            flatten: false,
        }
    }

    fn mem_store() -> MigrationMemStore {
        MigrationMemStore::new(&Arc::new(FaultPlan::none()))
    }

    /// A format-2 source with two USER snapshots of distinct sizes.
    fn setup_source(store: &mut MigrationMemStore) {
        store.create_image(&source(), TEST_FEATURES).unwrap();
        store.add_snapshot(&source(), 100, b"one").unwrap();
        store.add_snapshot(&source(), 200, b"two").unwrap();
    }

    /// The prepare flow of `prepare_impl` over the store. Q0 is the RADOS
    /// caller's (arguments, geometry, watcher veto); B1/B3 have no durable
    /// effect on the store.
    fn paired_prepare(store: &mut MigrationMemStore) -> c_int {
        prepare_on_store(store, &source(), &destination(), &request(), |_, _| Ok(()))
    }

    fn compensation(store: &mut MigrationMemStore) -> c_int {
        abort_on_store(
            store,
            7,
            b"",
            b"src",
            (None, ptr::null_mut()),
            |_, _| Ok(()),
        )
    }

    /// The source data and its name survive every prepare state: either the
    /// name still maps to the source or its MIGRATION entry can restore it.
    fn assert_source_never_lost(store: &mut MigrationMemStore, at: u64) {
        assert!(
            store.header_present(&source()).unwrap(),
            "the source header survives prepare (at {at})"
        );
        assert_eq!(
            store
                .snapshots(&source())
                .unwrap()
                .iter()
                .map(|snapshot| snapshot.id)
                .collect::<Vec<_>>(),
            vec![100, 200],
            "the source snapshots survive prepare (at {at})"
        );
        let named = store.directory_get(b"src").unwrap() == Some(b"s".to_vec());
        let trashed = store.trash_list().unwrap().iter().any(|entry| {
            entry.id == b"s".to_vec()
                && entry.name == b"src".to_vec()
                && entry.source == TRASH_SOURCE_MIGRATION
        });
        assert!(
            named || trashed,
            "the source name stays reachable (at {at})"
        );
    }

    fn assert_restored(store: &mut MigrationMemStore, at: u64) {
        assert_source_never_lost(store, at);
        assert!(
            store.read_record(&source()).unwrap().is_none(),
            "the source record is gone (at {at})"
        );
        assert_eq!(
            store.image_features(&source()).unwrap() & FEATURE_MIGRATING,
            0,
            "the source MIGRATING bit is cleared (at {at})"
        );
        assert_eq!(
            store.directory_get(b"src").unwrap(),
            Some(b"s".to_vec()),
            "the source name is restored (at {at})"
        );
        assert!(
            !store.header_present(&destination()).unwrap(),
            "the destination is removed (at {at})"
        );
    }

    fn assert_prepared(store: &mut MigrationMemStore) {
        let source_record = store.read_record(&source()).unwrap().unwrap();
        assert_eq!(source_record.header_type, HEADER_TYPE_SRC);
        assert_eq!(source_record.state, STATE_PREPARED);
        assert_eq!(source_record.image_id, b"d".to_vec());
        assert_eq!(source_record.overlap, 0);
        let destination_record = store.read_record(&destination()).unwrap().unwrap();
        assert_eq!(destination_record.header_type, HEADER_TYPE_DST);
        assert_eq!(destination_record.state, STATE_PREPARED);
        assert_eq!(destination_record.image_id, b"s".to_vec());
        assert_eq!(destination_record.overlap, SOURCE_SIZE);
        assert_eq!(destination_record.snap_seqs.len(), 2);
        // The source name is unlinked; the destination holds it.
        assert_eq!(store.directory_get(b"src").unwrap(), Some(b"d".to_vec()));
        assert_eq!(
            store.trash_list().unwrap(),
            vec![rustyrbd::migration_terminal::TrashEntry {
                id: b"s".to_vec(),
                name: b"src".to_vec(),
                source: TRASH_SOURCE_MIGRATION,
                state: TRASH_STATE_NORMAL,
            }]
        );
        // The destination carries both source snapshots by name.
        let destination_snapshots = store.snapshots(&destination()).unwrap();
        assert_eq!(
            destination_snapshots
                .iter()
                .map(|snapshot| snapshot.name.clone())
                .collect::<Vec<_>>(),
            vec![b"one".to_vec(), b"two".to_vec()]
        );
        // The MIGRATING bit is set on both records.
        assert_ne!(
            store.image_features(&source()).unwrap() & FEATURE_MIGRATING,
            0
        );
        assert_ne!(
            store.image_features(&destination()).unwrap() & FEATURE_MIGRATING,
            0
        );
    }

    #[test]
    fn paired_prepare_reaches_prepared() {
        let mut store = mem_store();
        setup_source(&mut store);
        let before = store.plan().mutations();
        assert_eq!(paired_prepare(&mut store), 0);
        // Q2 x4, Q3, Q4 x3, Q5 (2 revisions x 2 + head resize), Q6, Q8 x2.
        assert_eq!(store.plan().mutations() - before, 16);
        assert_prepared(&mut store);
        // A prepare re-run on a prepared pair is refused without a write.
        let after = store.plan().mutations();
        assert_eq!(paired_prepare(&mut store), -libc::EINVAL);
        assert_eq!(store.plan().mutations(), after);
    }

    /// A parent image with one snapshot, usable as the source's clone parent.
    fn parent_image(store: &mut MigrationMemStore) -> ImageRef {
        let parent = ImageRef {
            format: ImageFormat::V2,
            pool_id: 7,
            namespace: Vec::new(),
            name: b"parent".to_vec(),
            id: b"p".to_vec(),
        };
        store.create_image(&parent, TEST_FEATURES).unwrap();
        store.add_snapshot(&parent, 7, b"base").unwrap();
        parent
    }

    #[test]
    fn paired_prepare_refuses_mixed_revision_parents_at_q0() {
        let mut store = mem_store();
        // The first revision has no parent, then a parent is attached and a
        // second revision copies that parent: HEAD and revision 200 carry
        // parent data, revision 100 does not.
        store.create_image(&source(), TEST_FEATURES).unwrap();
        store.add_snapshot(&source(), 100, b"one").unwrap();
        let parent = parent_image(&mut store);
        store.attach_child(&parent, 7, &source(), 1 << 20).unwrap();
        store.add_snapshot(&source(), 200, b"two").unwrap();

        let before = store.plan().mutations();
        assert_eq!(paired_prepare(&mut store), -libc::EINVAL);
        // Q0 refuses before the first durable write: no mirror change, no
        // trash entry, no record, the name still resolves to the source.
        assert_eq!(store.plan().mutations(), before);
        assert!(store.trash_list().unwrap().is_empty());
        assert!(store.read_record(&source()).unwrap().is_none());
        assert_eq!(store.directory_get(b"src").unwrap(), Some(b"s".to_vec()));
        assert!(store.header_present(&source()).unwrap());

        // `flatten` is the supported path: it drops the parent and prepares.
        let flattened = PrepareRequest {
            flatten: true,
            ..request()
        };
        assert_eq!(
            prepare_on_store(
                &mut store,
                &source(),
                &destination(),
                &flattened,
                |_, _| Ok(()),
            ),
            0
        );
        assert_prepared(&mut store);
        let destination_record = store.read_record(&destination()).unwrap().unwrap();
        assert!(destination_record.flatten);
    }

    #[test]
    fn paired_prepare_copies_a_consistent_parented_source() {
        let mut store = mem_store();
        let parent = parent_image(&mut store);
        store.create_image(&source(), TEST_FEATURES).unwrap();
        store.attach_child(&parent, 7, &source(), 1 << 20).unwrap();
        store.add_snapshot(&source(), 100, b"one").unwrap();
        store.add_snapshot(&source(), 200, b"two").unwrap();

        let mut request = request();
        request.parent = Some(rustyrbd::ParentSpec {
            pool: 7,
            namespace: Vec::new(),
            image_id: b"p".to_vec(),
            snapshot_id: 7,
        });
        request.parent_overlap = 1 << 20;
        assert_eq!(
            prepare_on_store(&mut store, &source(), &destination(), &request, |_, _| Ok(
                ()
            )),
            0
        );
        assert_prepared(&mut store);
        // The destination is a clone of the common parent with the source HEAD
        // overlap.
        assert_eq!(store.parent_overlap(&destination()).unwrap(), 1 << 20);
    }

    #[test]
    fn paired_prepare_refuses_a_zero_head_overlap_source() {
        // A parented source whose HEAD overlap is zero (shrunk to 0 and grown
        // again) with a revision that still overlaps its parent. The pinned
        // `parent_attach` rejects `overlap == 0` (spec B.4), so the clone
        // registration cannot carry the source HEAD overlap and the prepare
        // stops at Q4 with `-EINVAL`; own compensation then restores the
        // source. Stock fails in the same snapshot copy (SetHeadRequest
        // attaches the HEAD overlap), and a zero overlap is only representable
        // through the `set_size` clamp of a zero-size image.
        let mut store = mem_store();
        let parent = parent_image(&mut store);
        store.create_image(&source(), TEST_FEATURES).unwrap();
        store.attach_child(&parent, 7, &source(), 1 << 20).unwrap();
        // The revision copies the HEAD overlap; the shrink then clamps only the
        // HEAD overlap to Some(0), and growing back keeps it.
        store.add_snapshot(&source(), 100, b"one").unwrap();
        store.set_size(&source(), 0).unwrap();
        store.set_size(&source(), 1 << 20).unwrap();
        assert_eq!(store.parent_overlap(&source()).unwrap(), 0);
        assert_eq!(
            store.snapshot_parent_overlap(&source(), 100).unwrap(),
            Some(1 << 20)
        );

        let mut request = request();
        request.parent = Some(rustyrbd::ParentSpec {
            pool: 7,
            namespace: Vec::new(),
            image_id: b"p".to_vec(),
            snapshot_id: 7,
        });
        request.parent_overlap = 0;
        assert_eq!(
            prepare_on_store(&mut store, &source(), &destination(), &request, |_, _| Ok(
                ()
            )),
            -libc::EINVAL
        );
        // Compensation restored the source and removed the destination.
        assert!(store.header_present(&source()).unwrap());
        assert!(store.read_record(&source()).unwrap().is_none());
        assert_eq!(
            store.image_features(&source()).unwrap() & FEATURE_MIGRATING,
            0
        );
        assert_eq!(store.directory_get(b"src").unwrap(), Some(b"s".to_vec()));
        assert!(store.trash_list().unwrap().is_empty());
        assert!(!store.header_present(&destination()).unwrap());
        assert_eq!(store.parent_overlap(&source()).unwrap(), 0);
        assert_eq!(
            store.snapshot_parent_overlap(&source(), 100).unwrap(),
            Some(1 << 20)
        );
    }

    #[test]
    fn paired_prepare_captures_and_disables_source_mirroring() {
        let mut store = mem_store();
        store.set_pool_mirror_mode(PoolMode::Image).unwrap();
        setup_source(&mut store);
        store
            .mirror_enable(&source(), MIRROR_MODE_SNAPSHOT)
            .unwrap();
        assert_eq!(paired_prepare(&mut store), 0);
        // Q1 removed the source record; the captured mode travels in the
        // destination record and only "a record existed" in the source record.
        assert!(!store.mirror_state(&source()).unwrap().record_present);
        let source_record = store.read_record(&source()).unwrap().unwrap();
        assert!(source_record.mirroring);
        assert_eq!(source_record.mirror_image_mode, MIRROR_MODE_JOURNAL);
        let destination_record = store.read_record(&destination()).unwrap().unwrap();
        assert!(destination_record.mirroring);
        assert_eq!(destination_record.mirror_image_mode, MIRROR_MODE_SNAPSHOT);
    }

    #[test]
    fn paired_prepare_moves_group_membership() {
        let mut store = mem_store();
        setup_source(&mut store);
        store.group_add_image(&group(), &source()).unwrap();
        assert_eq!(paired_prepare(&mut store), 0);
        assert_prepared(&mut store);
        // Q7: the group points at the destination.
        assert_eq!(store.group_of(&source()).unwrap(), None);
        assert_eq!(store.group_of(&destination()).unwrap(), Some(group()));
    }

    fn child(name: &str, id: &str) -> ImageRef {
        ImageRef {
            format: ImageFormat::V2,
            pool_id: 7,
            namespace: Vec::new(),
            name: name.as_bytes().to_vec(),
            id: id.as_bytes().to_vec(),
        }
    }

    #[test]
    fn paired_prepare_group_crash_points_converge() {
        let setup = Arc::new(FaultPlan::none());
        let mut store = MigrationMemStore::new(&setup);
        setup_source(&mut store);
        store.group_add_image(&group(), &source()).unwrap();
        let before = store.plan().mutations();
        assert_eq!(paired_prepare(&mut store), 0);
        let mutations = store.plan().mutations() - before;
        // Q7's remove and add are two durable mutations.
        assert_eq!(mutations, 18);

        for k in 0..=mutations {
            let setup = Arc::new(FaultPlan::none());
            let mut store = MigrationMemStore::new(&setup);
            setup_source(&mut store);
            store.group_add_image(&group(), &source()).unwrap();

            let crashing = Arc::new(FaultPlan::crash_after(k));
            let mut run = store.reopen(&crashing);
            let crashed = paired_prepare(&mut run);
            assert_source_never_lost(&mut run, k);
            if k < mutations {
                assert_eq!(crashed, CRASH_ERRNO, "crash {k}");
            } else {
                assert_eq!(crashed, 0, "the last crash point is a complete prepare");
            }

            let resume = Arc::new(FaultPlan::none());
            let mut run = store.reopen(&resume);
            let status = compensation(&mut run);
            if k == 0 {
                assert_eq!(status, -libc::EINVAL, "crash {k}");
                assert_source_never_lost(&mut run, k);
            } else {
                assert_eq!(status, 0, "compensation after crash {k}");
                assert_restored(&mut run, k);
                // R7-class window: a crash between Q7's remove and add leaves
                // the membership in neither image, so the group is lost; any
                // other crash restores it on the source.
                let restored = run.group_of(&source()).unwrap() == Some(group());
                let lost = run.group_of(&source()).unwrap().is_none()
                    && run.group_of(&destination()).unwrap().is_none();
                assert!(restored || lost, "group state after crash {k}");
            }
        }
    }

    #[test]
    fn paired_prepare_relinks_children_forward() {
        let mut store = mem_store();
        setup_source(&mut store);
        let first = child("gamma", "c1");
        let second = child("delta", "c2");
        for child_image in [&first, &second] {
            store.create_image(child_image, TEST_FEATURES).unwrap();
            store
                .attach_child(&source(), 100, child_image, 1 << 20)
                .unwrap();
        }

        assert_eq!(paired_prepare(&mut store), 0);
        assert_prepared(&mut store);
        // Q9 moved both registrations to the destination snapshot of the same
        // name and rewrote the parent reference, keeping the overlap.
        let mapped = store
            .snapshots(&destination())
            .unwrap()
            .into_iter()
            .find(|snapshot| snapshot.name == b"one")
            .unwrap()
            .id;
        assert!(store.children_of(&source(), 100).unwrap().is_empty());
        assert_eq!(
            store.children_of(&destination(), mapped).unwrap(),
            vec![
                ChildRef {
                    pool_id: 7,
                    namespace: Vec::new(),
                    image_id: b"c1".to_vec(),
                },
                ChildRef {
                    pool_id: 7,
                    namespace: Vec::new(),
                    image_id: b"c2".to_vec(),
                },
            ]
        );
        for child_image in [&first, &second] {
            let parent = store.parent_of(child_image).unwrap().unwrap();
            assert_eq!(parent.image_id, b"d".to_vec());
            assert_eq!(parent.snap_id, mapped);
            assert_eq!(store.parent_overlap(child_image).unwrap(), 1 << 20);
        }
    }

    #[test]
    fn paired_prepare_child_relink_crash_points_converge() {
        let setup = Arc::new(FaultPlan::none());
        let mut store = MigrationMemStore::new(&setup);
        setup_source(&mut store);
        let first = child("gamma", "c1");
        let second = child("delta", "c2");
        for child_image in [&first, &second] {
            store.create_image(child_image, TEST_FEATURES).unwrap();
            store
                .attach_child(&source(), 100, child_image, 1 << 20)
                .unwrap();
        }
        let before = store.plan().mutations();
        assert_eq!(paired_prepare(&mut store), 0);
        let mutations = store.plan().mutations() - before;
        // One extra durable mutation per child registration (Q9).
        assert_eq!(mutations, 18);

        for k in 0..=mutations {
            let setup = Arc::new(FaultPlan::none());
            let mut store = MigrationMemStore::new(&setup);
            setup_source(&mut store);
            for child_image in [&first, &second] {
                store.create_image(child_image, TEST_FEATURES).unwrap();
                store
                    .attach_child(&source(), 100, child_image, 1 << 20)
                    .unwrap();
            }

            let crashing = Arc::new(FaultPlan::crash_after(k));
            let mut run = store.reopen(&crashing);
            let crashed = paired_prepare(&mut run);
            assert_source_never_lost(&mut run, k);
            if k < mutations {
                assert_eq!(crashed, CRASH_ERRNO, "crash {k}");
            } else {
                assert_eq!(crashed, 0, "the last crash point is a complete prepare");
            }

            let resume = Arc::new(FaultPlan::none());
            let mut run = store.reopen(&resume);
            let status = compensation(&mut run);
            if k == 0 {
                // Nothing durable yet: the abort refuses like stock.
                assert_eq!(status, -libc::EINVAL, "crash {k}");
                assert_source_never_lost(&mut run, k);
            } else {
                assert_eq!(status, 0, "compensation after crash {k}");
                assert_restored(&mut run, k);
                // Every child ends up back on the source snapshot.
                for child_image in [&first, &second] {
                    let parent = run.parent_of(child_image).unwrap().unwrap();
                    assert_eq!(parent.image_id, b"s".to_vec(), "crash {k}");
                    assert_eq!(parent.snap_id, 100, "crash {k}");
                }
            }
        }
    }

    #[test]
    fn paired_prepare_crash_points_leave_the_source_and_compensate() {
        let setup = Arc::new(FaultPlan::none());
        let mut store = MigrationMemStore::new(&setup);
        setup_source(&mut store);
        let before = store.plan().mutations();
        assert_eq!(paired_prepare(&mut store), 0);
        let mutations = store.plan().mutations() - before;
        // Q2 x4, Q3, Q4 x3, Q5 (2 revisions x 2 + head resize), Q6, Q8 x2.
        assert_eq!(mutations, 16);

        for k in 0..=mutations {
            let setup = Arc::new(FaultPlan::none());
            let mut store = MigrationMemStore::new(&setup);
            setup_source(&mut store);

            let crashing = Arc::new(FaultPlan::crash_after(k));
            let mut run = store.reopen(&crashing);
            let crashed = paired_prepare(&mut run);
            assert_source_never_lost(&mut run, k);
            if k < mutations {
                assert_eq!(crashed, CRASH_ERRNO, "crash {k} must stop at the plan");
            } else {
                assert_eq!(crashed, 0, "the last crash point is a complete prepare");
            }

            // Own compensation over the durable state the crash left.
            let resume = Arc::new(FaultPlan::none());
            let mut run = store.reopen(&resume);
            let status = compensation(&mut run);
            if k == 0 {
                // Q1/Q2-before-trash: nothing durable, so the abort refuses
                // like stock (`-EINVAL`, the R8 mirror window).
                assert_eq!(status, -libc::EINVAL, "crash {k}");
                assert_source_never_lost(&mut run, k);
            } else {
                assert_eq!(status, 0, "compensation after crash {k}");
                assert_restored(&mut run, k);
            }
        }
    }

    #[test]
    fn paired_prepare_compensates_a_failed_stage_d8() {
        let setup = Arc::new(FaultPlan::none());
        let mut store = MigrationMemStore::new(&setup);
        setup_source(&mut store);
        let before = store.plan().mutations();
        assert_eq!(paired_prepare(&mut store), 0);
        let mutations = store.plan().mutations() - before;

        for k in 0..mutations {
            let setup = Arc::new(FaultPlan::none());
            let mut store = MigrationMemStore::new(&setup);
            setup_source(&mut store);

            let failing = Arc::new(FaultPlan::fail_at(k));
            let mut run = store.reopen(&failing);
            let failed = paired_prepare(&mut run);
            assert_eq!(failed, CRASH_ERRNO, "mutation {k} must fail");
            assert_source_never_lost(&mut run, k);

            let after = Arc::new(FaultPlan::none());
            let mut run = store.reopen(&after);
            if k == 0 {
                // Nothing durable yet: the source is unchanged.
                assert_source_never_lost(&mut run, k);
                assert!(run.read_record(&source()).unwrap().is_none());
                assert_eq!(run.directory_get(b"src").unwrap(), Some(b"s".to_vec()));
            } else {
                // D8/Q2 compensation restored the source and removed the
                // destination the failed prepare had already created.
                assert_restored(&mut run, k);
            }
        }
    }

    #[test]
    fn paired_prepare_refuses_a_destination_name_that_is_taken() {
        let mut store = mem_store();
        setup_source(&mut store);
        // A different image already holds the destination name.
        let other = ImageRef {
            format: ImageFormat::V2,
            pool_id: 7,
            namespace: Vec::new(),
            name: b"dst".to_vec(),
            id: b"other".to_vec(),
        };
        store.create_image(&other, TEST_FEATURES).unwrap();
        let destination = ImageRef {
            format: ImageFormat::V2,
            name: b"dst".to_vec(),
            ..destination()
        };
        let before = store.plan().mutations();
        let status = prepare_on_store(&mut store, &source(), &destination, &request(), |_, _| {
            Ok(())
        });
        assert_eq!(status, -libc::EEXIST);
        assert_eq!(store.plan().mutations(), before);
    }

    #[test]
    fn paired_prepare_refuses_non_user_snapshots() {
        // A trash-namespace revision and a mirror-namespace primary snapshot
        // (the one a snapshot-mode mirror enable leaves behind) are both
        // non-USER: Q0 refuses and changes nothing.
        for mirror in [false, true] {
            let mut store = mem_store();
            setup_source(&mut store);
            if mirror {
                store
                    .add_mirror_snapshot(&source(), 300, b".mirror.primary.test")
                    .unwrap();
                store
                    .mirror_enable(&source(), MIRROR_MODE_SNAPSHOT)
                    .unwrap();
            } else {
                store
                    .add_trash_snapshot(&source(), 300, b"trashed")
                    .unwrap();
            }
            let policy = store.mirror_state(&source()).unwrap();
            let before = store.plan().mutations();
            assert_eq!(paired_prepare(&mut store), -libc::EBUSY);
            // Q0 refuses before the first durable write: no mirror change, no
            // trash entry, no record, the name still resolves to the source.
            assert_eq!(store.plan().mutations(), before);
            assert!(store.trash_list().unwrap().is_empty());
            assert!(store.read_record(&source()).unwrap().is_none());
            assert_eq!(store.directory_get(b"src").unwrap(), Some(b"s".to_vec()));
            assert!(store.header_present(&source()).unwrap());
            assert_eq!(store.mirror_state(&source()).unwrap(), policy);
            assert_eq!(
                store.snapshots(&source()).unwrap().len(),
                3,
                "the source revisions survive the refusal (mirror={mirror})"
            );
        }
    }

    #[test]
    fn prepare_plan_stage_list_is_q1_to_q9() {
        let mut store = mem_store();
        setup_source(&mut store);
        let observation = prepare_observation(&mut store, &source(), &destination()).unwrap();
        let plan = rustyrbd::migration_terminal::plan(Terminal::Prepare, &observation).unwrap();
        assert_eq!(
            plan.stages(),
            &[
                Stage::Q1,
                Stage::Q2,
                Stage::Q3,
                Stage::Q4,
                Stage::Q5,
                Stage::Q6,
                Stage::Q7,
                Stage::Q8,
                Stage::Q9
            ]
        );
        assert_eq!(observation.invocation, Invocation::SourceName);
        assert!(!observation.destination.header_present);
        assert_eq!(observation.source.snapshots, SnapshotSet::UserOnly);
    }
}
#[cfg(test)]
mod format1_migration_tests {
    //! WP-7 S3/S4: prepare, execute reader, commit and abort of a format-1
    //! source (spec "Format-1 source", Q0-Q9 / K0-K5 / B0-B13;
    //! gap-plan-briefs/WP-7.md stages S3 and S4).
    //!
    //! The store is the in-memory `MigrationMemStore` (fake provider, no
    //! cluster): a v1 header object with its snapshot array and the TMAP name,
    //! plus the real `cls_rbd` handlers. The FFI shell and the RADOS writer are
    //! covered by the live `format1-migration` gate (S5); the format-1 reader
    //! helpers and the malformed-header errno are tested here.

    use super::*;
    use rustyrbd::fault_plan::{CRASH_ERRNO, FaultPlan};
    use rustyrbd::migration_mem::MigrationMemStore;
    use rustyrbd::migration_store::MigrationStoreRead;
    use rustyrbd::migration_terminal::{STATE_EXECUTED, STATE_PREPARED, STATE_PREPARING};
    use rustyrbd::{RBD_HEADER_TEXT, RBD_MIGRATE_HEADER_TEXT};
    use std::sync::Arc;

    const POOL: i64 = 7;
    const SOURCE_SIZE: u64 = 4 << 20;
    const SNAPSHOT_ONE: u64 = 1 << 20;
    const SNAPSHOT_TWO: u64 = 2 << 20;
    /// Not the testkit default 22: the destination must inherit the source
    /// header's order (spec Q0/Q4).
    const SOURCE_ORDER: u8 = 20;

    /// The format-1 source: no ID, its name is its identity.
    fn source() -> ImageRef {
        ImageRef {
            format: ImageFormat::V1,
            pool_id: POOL,
            namespace: Vec::new(),
            name: b"src".to_vec(),
            id: Vec::new(),
        }
    }

    /// The default destination: the source name, a format-2 image with an ID.
    fn destination() -> ImageRef {
        destination_named(b"src")
    }

    fn destination_named(name: &[u8]) -> ImageRef {
        ImageRef {
            format: ImageFormat::V2,
            pool_id: POOL,
            namespace: Vec::new(),
            name: name.to_vec(),
            id: b"d".to_vec(),
        }
    }

    fn mem_store() -> MigrationMemStore {
        MigrationMemStore::new(&Arc::new(FaultPlan::none()))
    }

    /// A v1 source with two USER snapshots of distinct sizes, HEAD 4 MiB.
    fn setup(store: &mut MigrationMemStore) {
        store
            .create_legacy_image(
                &source(),
                SOURCE_ORDER,
                SOURCE_SIZE,
                &[(11, b"one", SNAPSHOT_ONE), (12, b"two", SNAPSHOT_TWO)],
            )
            .unwrap();
    }

    /// The Q0 request `prepare_impl` builds for this source: features 0
    /// (source mask), order from the header, stripe unit `2^order`, count 1,
    /// no parent (OPEN-3: the destination gets only MIGRATING at Q6).
    fn request() -> PrepareRequest {
        PrepareRequest {
            geometry: DestinationImage {
                id: b"d".to_vec(),
                size: SOURCE_SIZE,
                features: 0,
                order: SOURCE_ORDER,
                stripe_unit: 1u64 << SOURCE_ORDER,
                stripe_count: 1,
                data_pool: None,
            },
            parent: None,
            parent_overlap: 0,
            flatten: false,
        }
    }

    fn prepare_to(store: &mut MigrationMemStore, destination: &ImageRef) -> c_int {
        prepare_on_store(store, &source(), destination, &request(), |_, _| Ok(()))
    }

    fn prepare(store: &mut MigrationMemStore) -> c_int {
        prepare_to(store, &destination())
    }

    /// The v1 crash table's own column plus the S3 invariants.
    fn assert_prepared(store: &mut MigrationMemStore, destination: &ImageRef) {
        let source_record = store.read_record(&source()).unwrap().unwrap();
        assert_eq!(source_record.header_type, HEADER_TYPE_SRC);
        assert_eq!(source_record.state, STATE_PREPARED);
        assert_eq!(source_record.image_id, destination.id);
        assert_eq!(source_record.overlap, 0);

        let destination_record = store.read_record(destination).unwrap().unwrap();
        assert_eq!(destination_record.header_type, HEADER_TYPE_DST);
        assert_eq!(destination_record.state, STATE_PREPARED);
        // Q6 names the format-1 source with the empty ID (its identity is the
        // name), never a v2 identity.
        assert!(destination_record.image_id.is_empty());
        assert_eq!(destination_record.image_name, b"src".to_vec());
        assert_eq!(destination_record.overlap, SOURCE_SIZE);

        // The destination's only feature is MIGRATING (OPEN-3: source mask 0,
        // no FEATURES option).
        assert_eq!(
            store.image_features(destination).unwrap(),
            FEATURE_MIGRATING
        );
        // Order inherited from the v1 header, HEAD size from the header.
        assert_eq!(
            store.image_geometry(destination).unwrap(),
            (SOURCE_ORDER, SOURCE_SIZE)
        );
        // A v1 source has no parent, so the destination is never a clone.
        assert!(store.parent_of(destination).unwrap().is_none());

        // Per-snapshot sizes and the id mapping (snap_seqs).
        let snapshots = store.snapshots(destination).unwrap();
        assert_eq!(
            snapshots
                .iter()
                .map(|snapshot| (snapshot.name.clone(), snapshot.size))
                .collect::<Vec<_>>(),
            vec![
                (b"one".to_vec(), SNAPSHOT_ONE),
                (b"two".to_vec(), SNAPSHOT_TWO)
            ]
        );
        assert_eq!(destination_record.snap_seqs.len(), 2);
        for (source_id, destination_id) in &destination_record.snap_seqs {
            let expected = if *source_id == 11 {
                SNAPSHOT_ONE
            } else {
                SNAPSHOT_TWO
            };
            let snapshot = snapshots
                .iter()
                .find(|snapshot| snapshot.id == *destination_id)
                .expect("snap_seqs names a created destination snapshot");
            assert_eq!(snapshot.size, expected);
        }

        // Q2: the v1 name is unlinked from the TMAP; Q4 gives it to the v2
        // destination. No MIGRATION trash entry and no source ID object.
        assert!(!store.name_listed(&source()).unwrap());
        assert_eq!(
            store.directory_get(&destination.name).unwrap(),
            Some(destination.id.clone())
        );
        assert!(store.trash_list().unwrap().is_empty());
        // With the default same-name destination, `rbd_id.<name>` belongs to
        // the v2 destination (Q4); the source never creates it. The
        // different-name crash matrix asserts its absence for the source name.

        // Q7/Q9 are no-ops for a v1 source (no group, never a parent).
        assert_eq!(store.group_of(&source()).unwrap(), None);
        assert_eq!(store.group_of(destination).unwrap(), None);
        assert!(store.children_of(&source(), 11).unwrap().is_empty());
    }

    /// The marker is exactly the 34 text bytes; the rest of `<name>.rbd` is
    /// byte-identical (spec "Migration marker").
    fn assert_marker(store: &mut MigrationMemStore, before: &[u8]) {
        let after = store.legacy_header_bytes(&source()).unwrap().unwrap();
        assert_eq!(
            &after[..RBD_HEADER_TEXT.len()],
            RBD_MIGRATE_HEADER_TEXT.as_slice()
        );
        assert_eq!(
            &after[RBD_HEADER_TEXT.len()..],
            &before[RBD_HEADER_TEXT.len()..]
        );
    }

    fn assert_source_intact(store: &mut MigrationMemStore, before: &[u8], at: u64) {
        assert!(store.header_present(&source()).unwrap(), "header at {at}");
        assert_eq!(
            store
                .snapshots(&source())
                .unwrap()
                .iter()
                .map(|snapshot| (snapshot.id, snapshot.size))
                .collect::<Vec<_>>(),
            vec![(11, SNAPSHOT_ONE), (12, SNAPSHOT_TWO)],
            "snapshots at {at}"
        );
        assert!(
            store.trash_list().unwrap().is_empty(),
            "no trash entry at {at}"
        );
        let header = store.legacy_header_bytes(&source()).unwrap().unwrap();
        assert_eq!(
            &header[RBD_HEADER_TEXT.len()..],
            &before[RBD_HEADER_TEXT.len()..],
            "header tail at {at}"
        );
    }

    #[test]
    fn format1_prepare_reaches_prepared() {
        let mut store = mem_store();
        setup(&mut store);
        let before = store.legacy_header_bytes(&source()).unwrap().unwrap();
        let mutations = store.plan().mutations();
        assert_eq!(prepare(&mut store), 0);
        // Q2 x1, Q3, Q4 x3, Q5 (2 revisions x (resize, snapshot) + HEAD
        // resize), Q6, Q8 x2. Q7/Q9 are no-ops.
        assert_eq!(store.plan().mutations() - mutations, 13);
        assert_prepared(&mut store, &destination());
        assert_marker(&mut store, &before);
        assert_source_intact(&mut store, &before, 13);
        // A same-name destination does not conflict: the v1 header is not part
        // of the v2 existence check and Q2 already unlinked the TMAP key.
        assert_eq!(store.directory_get(b"src").unwrap(), Some(b"d".to_vec()));
        // A re-prepare is the Q0 writable admission of a migration source:
        // `-EROFS`, no write.
        let after = store.plan().mutations();
        assert_eq!(prepare(&mut store), -libc::EROFS);
        assert_eq!(store.plan().mutations(), after);
    }

    #[test]
    fn format1_prepare_q2_crash_re_prepares_with_the_idempotent_unlink() {
        // D1/V1-2: a crash between Q2 and Q3 leaves the name unlinked with no
        // record. The re-run's Q2 RM of the absent key is success, so the
        // prepare converges instead of stranding the image unlisted.
        let setup_plan = Arc::new(FaultPlan::none());
        let mut store = MigrationMemStore::new(&setup_plan);
        setup(&mut store);
        let before = store.legacy_header_bytes(&source()).unwrap().unwrap();

        let crashing = Arc::new(FaultPlan::crash_after(1));
        let mut run = store.reopen(&crashing);
        assert_eq!(prepare(&mut run), CRASH_ERRNO);
        // Q2 is the one durable mutation: name gone, header ordinary, no
        // record, no trash entry and no ID object.
        assert!(!run.name_listed(&source()).unwrap());
        assert!(run.read_record(&source()).unwrap().is_none());
        assert_eq!(run.legacy_header_bytes(&source()).unwrap().unwrap(), before);
        assert!(!run.id_object_present(&source()).unwrap());
        assert_source_intact(&mut run, &before, 1);

        let resume = Arc::new(FaultPlan::none());
        let mut run = store.reopen(&resume);
        assert_eq!(prepare(&mut run), 0);
        assert_prepared(&mut run, &destination());
        assert_marker(&mut run, &before);
    }

    #[test]
    fn format1_prepare_crash_points_match_the_v1_table() {
        let mutations = {
            let setup_plan = Arc::new(FaultPlan::none());
            let mut store = MigrationMemStore::new(&setup_plan);
            setup(&mut store);
            let plan = Arc::new(FaultPlan::none());
            let mut run = store.reopen(&plan);
            assert_eq!(prepare_to(&mut run, &destination_named(b"dst")), 0);
            plan.mutations()
        };
        assert_eq!(mutations, 13);

        for k in 0..=mutations {
            // A different destination name keeps `rbd_id.<source name>` absent:
            // the same-name destination legitimately owns that object.
            let destination = destination_named(b"dst");
            let setup_plan = Arc::new(FaultPlan::none());
            let mut store = MigrationMemStore::new(&setup_plan);
            setup(&mut store);
            let before = store.legacy_header_bytes(&source()).unwrap().unwrap();
            let crashing = Arc::new(FaultPlan::crash_after(k));
            let mut run = store.reopen(&crashing);
            let crashed = prepare_to(&mut run, &destination);
            assert_eq!(
                crashed,
                if k < mutations { CRASH_ERRNO } else { 0 },
                "crash {k}"
            );
            assert_source_intact(&mut run, &before, k);
            assert!(
                !run.id_object_present(&source()).unwrap(),
                "no source ID object at {k}"
            );
            let header = run.legacy_header_bytes(&source()).unwrap().unwrap();
            let magic = if k >= 2 {
                RBD_MIGRATE_HEADER_TEXT.as_slice()
            } else {
                RBD_HEADER_TEXT.as_slice()
            };
            assert_eq!(&header[..RBD_HEADER_TEXT.len()], magic, "magic at {k}");

            match k {
                0 => {
                    assert!(run.name_listed(&source()).unwrap(), "Q1: nothing durable");
                    assert!(run.read_record(&source()).unwrap().is_none());
                }
                1 => {
                    // Q2 done: the TMAP key is gone, the header is ordinary.
                    assert!(!run.name_listed(&source()).unwrap());
                    assert!(run.read_record(&source()).unwrap().is_none());
                }
                2 => {
                    // Q3 done: SRC PREPARING, no destination identity yet.
                    assert!(!run.name_listed(&source()).unwrap());
                    assert_eq!(
                        run.read_record(&source()).unwrap().unwrap().header_type,
                        HEADER_TYPE_SRC
                    );
                    assert!(!run.header_present(&destination).unwrap());
                    assert_eq!(run.directory_get(b"dst").unwrap(), None);
                }
                3 => {
                    // Q4 step 1: the destination directory entry exists, its
                    // header does not.
                    assert_eq!(run.directory_get(b"dst").unwrap(), Some(b"d".to_vec()));
                    assert!(!run.header_present(&destination).unwrap());
                }
                4 => {
                    // Q4 step 2: the destination ID object exists.
                    assert!(run.id_object_present(&destination).unwrap());
                    assert!(!run.header_present(&destination).unwrap());
                }
                5..=10 => {
                    // Q4 done / Q5 in progress: a record-less destination.
                    assert!(run.header_present(&destination).unwrap());
                    assert!(run.read_record(&destination).unwrap().is_none());
                    let expected = if k >= 9 {
                        2
                    } else if k >= 7 {
                        1
                    } else {
                        0
                    };
                    assert_eq!(
                        run.snapshots(&destination).unwrap().len(),
                        expected,
                        "Q5 snapshots at {k}"
                    );
                }
                11 => {
                    // Q6: DST PREPARING names the format-1 source by name.
                    let record = run.read_record(&destination).unwrap().unwrap();
                    assert_eq!(record.header_type, HEADER_TYPE_DST);
                    assert!(record.image_id.is_empty());
                }
                12 => {
                    // Q8 step 1: the source is PREPARED, the destination still
                    // PREPARING.
                    assert_eq!(
                        run.read_record(&source()).unwrap().unwrap().state,
                        STATE_PREPARED
                    );
                    assert_eq!(
                        run.read_record(&destination).unwrap().unwrap().state,
                        STATE_PREPARING
                    );
                }
                _ => {
                    assert_eq!(
                        run.read_record(&source()).unwrap().unwrap().state,
                        STATE_PREPARED
                    );
                    assert_eq!(
                        run.read_record(&destination).unwrap().unwrap().state,
                        STATE_PREPARED
                    );
                    assert_prepared(&mut run, &destination);
                }
            }

            // Re-run: only the Q2-only states converge (D1); a recorded source
            // is a migration source (`-EROFS`) and the re-run writes nothing.
            let resume = Arc::new(FaultPlan::none());
            let mut rerun = store.reopen(&resume);
            let status = prepare_to(&mut rerun, &destination);
            if k <= 1 {
                assert_eq!(status, 0, "re-run after crash {k}");
                assert_prepared(&mut rerun, &destination);
            } else {
                assert_eq!(status, -libc::EROFS, "re-run after crash {k}");
                assert_eq!(resume.mutations(), 0, "no write after crash {k}");
            }
        }
    }

    #[test]
    fn format1_prepare_refuses_a_malformed_header() {
        // A magic that is neither text nor marker: -ENXIO (Q0).
        let mut store = mem_store();
        setup(&mut store);
        let mut bytes = store.legacy_header_bytes(&source()).unwrap().unwrap();
        bytes[..RBD_HEADER_TEXT.len()].fill(b'x');
        store.set_legacy_header_bytes(&source(), &bytes).unwrap();
        let before = store.plan().mutations();
        assert_eq!(prepare(&mut store), -libc::ENXIO);
        assert_eq!(store.plan().mutations(), before);

        // A short header with a valid magic: -EIO (Q0).
        let mut store = mem_store();
        setup(&mut store);
        let bytes = store.legacy_header_bytes(&source()).unwrap().unwrap();
        store
            .set_legacy_header_bytes(&source(), &bytes[..64])
            .unwrap();
        let before = store.plan().mutations();
        assert_eq!(prepare(&mut store), -libc::EIO);
        assert_eq!(store.plan().mutations(), before);
    }

    // ---- WP-7 S4: execute reader, commit and abort ------------------------

    /// The prepared pair with both records EXECUTED: the durable state right
    /// before commit K1 and abort B4. Returns the source header bytes before
    /// the commit/abort touched them.
    fn executed_to(store: &mut MigrationMemStore, destination: &ImageRef) -> Vec<u8> {
        assert_eq!(prepare_to(store, destination), 0);
        store
            .set_record_state(&source(), STATE_EXECUTED, b"")
            .unwrap();
        store
            .set_record_state(destination, STATE_EXECUTED, b"")
            .unwrap();
        store.legacy_header_bytes(&source()).unwrap().unwrap()
    }

    /// The commit/abort entry points of `commit_impl`/`abort_impl` over the
    /// store. The watcher veto and the RADOS owner probe have no durable effect
    /// and are the live gate's (S5).
    fn paired_commit(store: &mut MigrationMemStore, name: &[u8]) -> c_int {
        commit_on_store(store, POOL, b"", name, (None, ptr::null_mut()), |_, _| {
            Ok(())
        })
    }

    fn paired_abort(store: &mut MigrationMemStore, name: &[u8]) -> c_int {
        abort_on_store(store, POOL, b"", name, (None, ptr::null_mut()), |_, _| {
            Ok(())
        })
    }

    /// The fixed header a marker write, a snapshot removal and a directory
    /// change never touch: the text slot is checked separately (it is the
    /// marker), the array bookkeeping (`snap_seq`, `snap_count`,
    /// `names_len`) moves with K2.
    fn assert_fixed_header(header: &[u8], before: &[u8], at: u64) {
        assert_eq!(&header[34..88], &before[34..88], "fixed header at {at}");
        assert_eq!(&header[100..104], &before[100..104], "fixed tail at {at}");
    }

    /// The v1 crash-table invariants of every commit/abort mutation: the magic
    /// is exactly `magic` (the 34-byte marker, or the ordinary text after
    /// B12), the rest of the header is byte-identical — except the snapshot
    /// array bookkeeping when K2 removed a snapshot — and the source never
    /// gains an `rbd_id.<name>` object or a MIGRATION trash entry. Returns
    /// whether the source header object still exists (only K3 removes it).
    fn assert_crash_state(
        store: &mut MigrationMemStore,
        before: &[u8],
        at: u64,
        magic: &[u8],
        arrays_changed: bool,
    ) -> bool {
        assert!(
            !store.id_object_present(&source()).unwrap(),
            "no source ID object at {at}"
        );
        assert!(
            store.trash_list().unwrap().is_empty(),
            "no MIGRATION trash entry at {at}"
        );
        let Some(header) = store.legacy_header_bytes(&source()).unwrap() else {
            return false;
        };
        assert_eq!(&header[..RBD_HEADER_TEXT.len()], magic, "magic at {at}");
        if arrays_changed {
            assert_fixed_header(&header, before, at);
        } else {
            assert_eq!(
                &header[RBD_HEADER_TEXT.len()..],
                &before[RBD_HEADER_TEXT.len()..],
                "header tail at {at}"
            );
        }
        true
    }

    /// The committed v1 pair: the destination is an ordinary format-2 image
    /// with its snapshots, and the source (header, TMAP name, snapshots, ID
    /// object) is gone. A commit never writes source data.
    fn assert_committed(store: &mut MigrationMemStore, destination: &ImageRef) {
        assert!(store.header_present(destination).unwrap());
        assert!(store.read_record(destination).unwrap().is_none());
        assert_eq!(
            store.image_features(destination).unwrap() & FEATURE_MIGRATING,
            0
        );
        assert_eq!(store.snapshots(destination).unwrap().len(), 2);
        assert!(!store.header_present(&source()).unwrap());
        assert!(!store.name_listed(&source()).unwrap());
        assert!(store.trash_list().unwrap().is_empty());
        assert!(store.reverts().is_empty());
    }

    /// The aborted v1 pair: the source is an ordinary, listed format-1 image
    /// with its snapshots and its size; the destination is gone.
    fn assert_aborted(store: &mut MigrationMemStore, destination: &ImageRef) {
        assert!(store.header_present(&source()).unwrap());
        assert!(store.name_listed(&source()).unwrap());
        assert!(store.read_record(&source()).unwrap().is_none());
        assert_eq!(
            &store.legacy_header_bytes(&source()).unwrap().unwrap()[..RBD_HEADER_TEXT.len()],
            RBD_HEADER_TEXT.as_slice()
        );
        assert_eq!(
            store.image_geometry(&source()).unwrap(),
            (SOURCE_ORDER, SOURCE_SIZE)
        );
        assert_eq!(
            store
                .snapshots(&source())
                .unwrap()
                .iter()
                .map(|snapshot| (snapshot.id, snapshot.size))
                .collect::<Vec<_>>(),
            vec![(11, SNAPSHOT_ONE), (12, SNAPSHOT_TWO)]
        );
        assert!(!store.header_present(destination).unwrap());
        assert_eq!(store.directory_get(&destination.name).unwrap(), None);
        assert!(store.trash_list().unwrap().is_empty());
    }

    #[test]
    fn format1_commit_runs_k1_k2_k3_without_k4() {
        let mut store = mem_store();
        setup(&mut store);
        executed_to(&mut store, &destination());
        let mutations = store.plan().mutations();
        assert_eq!(paired_commit(&mut store, b"src"), 0);
        // K1, K2 (two snapshots), K3. K4 has no trash entry to remove.
        assert_eq!(store.plan().mutations() - mutations, 4);
        assert_committed(&mut store, &destination());
        // The same-name destination keeps the name in the format-2 directory.
        assert_eq!(store.directory_get(b"src").unwrap(), Some(b"d".to_vec()));
        // A re-run resolves the ordinary same-name destination: it is not
        // migrating (`-EINVAL`), and nothing is left to clean.
        assert_eq!(paired_commit(&mut store, b"src"), -libc::EINVAL);
    }

    #[test]
    fn format1_commit_crash_points_match_the_v1_table() {
        // A distinct destination name keeps `rbd_id.<source name>` absent: the
        // same-name destination legitimately owns that object.
        let destination = destination_named(b"dst");
        let mutations = {
            let mut store = mem_store();
            setup(&mut store);
            executed_to(&mut store, &destination);
            let before = store.plan().mutations();
            assert_eq!(paired_commit(&mut store, b"src"), 0);
            store.plan().mutations() - before
        };
        assert_eq!(mutations, 4);

        for k in 0..=mutations {
            let mut store = mem_store();
            setup(&mut store);
            let before = executed_to(&mut store, &destination);
            let crashing = Arc::new(FaultPlan::crash_after(k));
            let mut run = store.reopen(&crashing);
            let crashed = paired_commit(&mut run, b"src");
            assert_eq!(
                crashed,
                if k < mutations { CRASH_ERRNO } else { 0 },
                "crash {k}"
            );
            // The source header survives until K3 (the last mutation); K2 is
            // the only stage that rewrites its snapshot arrays.
            assert_eq!(
                assert_crash_state(
                    &mut run,
                    &before,
                    k,
                    RBD_MIGRATE_HEADER_TEXT.as_slice(),
                    (2..=3).contains(&k)
                ),
                k < mutations,
                "source header at {k}"
            );
            // The destination survives every commit point (I3/I4).
            assert!(run.header_present(&destination).unwrap(), "crash {k}");
            match k {
                0 => {
                    // Nothing durable: both records EXECUTED, name unlisted.
                    assert!(run.read_record(&destination).unwrap().is_some());
                    assert_eq!(
                        run.read_record(&source()).unwrap().unwrap().state,
                        STATE_EXECUTED
                    );
                    assert!(!run.name_listed(&source()).unwrap());
                }
                1 => {
                    // K1: the destination is ordinary, both source snapshots
                    // remain.
                    assert!(run.read_record(&destination).unwrap().is_none());
                    assert_eq!(run.snapshots(&source()).unwrap().len(), 2);
                }
                2 => {
                    // K2 newest first: the newer snapshot is gone.
                    assert_eq!(
                        run.snapshots(&source())
                            .unwrap()
                            .iter()
                            .map(|snapshot| snapshot.id)
                            .collect::<Vec<_>>(),
                        vec![11],
                        "crash {k}"
                    );
                }
                3 => {
                    // K2 done: the header stays, only the TMAP key is left.
                    assert!(run.snapshots(&source()).unwrap().is_empty());
                    assert!(run.header_present(&source()).unwrap());
                    assert!(!run.name_listed(&source()).unwrap());
                }
                _ => assert_committed(&mut run, &destination),
            }

            // Resume with own: the D4 proof (source EXECUTED + the destination
            // identity) carries a crash after K1 through K2/K3; after the last
            // mutation nothing is left to resolve.
            let resume = Arc::new(FaultPlan::none());
            let mut rerun = store.reopen(&resume);
            let status = paired_commit(&mut rerun, b"src");
            if k < mutations {
                assert_eq!(status, 0, "resume after crash {k} (crashed {crashed})");
                assert_committed(&mut rerun, &destination);
            } else {
                assert_eq!(status, -libc::ENOENT, "re-run after the last mutation");
            }
        }
    }

    #[test]
    fn format1_commit_resumes_by_source_name_after_k1_d4() {
        // Distinct names: the unlinked v1 source name still resolves through
        // its header object, so the commit resumes at K2 (V1-6).
        let destination = destination_named(b"dst");
        let mut store = mem_store();
        setup(&mut store);
        executed_to(&mut store, &destination);
        let crashing = Arc::new(FaultPlan::crash_after(1));
        let mut run = store.reopen(&crashing);
        assert_eq!(paired_commit(&mut run, b"src"), CRASH_ERRNO);
        assert!(run.read_record(&destination).unwrap().is_none());
        assert_eq!(run.snapshots(&source()).unwrap().len(), 2);

        let resume = Arc::new(FaultPlan::none());
        let mut run = store.reopen(&resume);
        assert_eq!(paired_commit(&mut run, b"src"), 0);
        assert_committed(&mut run, &destination);
    }

    #[test]
    fn format1_commit_d4_refuses_without_the_destination_or_the_executed_proof() {
        // No destination header: never delete the source without the proof.
        let mut store = mem_store();
        setup(&mut store);
        executed_to(&mut store, &destination());
        store.remove_record(&destination()).unwrap();
        store
            .remove_image(&destination(), false, &mut |_, _| 0)
            .unwrap();
        let before = store.legacy_header_bytes(&source()).unwrap().unwrap();
        assert_eq!(paired_commit(&mut store, b"src"), -libc::ENOENT);
        assert!(store.header_present(&source()).unwrap());
        assert_eq!(
            store.legacy_header_bytes(&source()).unwrap().unwrap(),
            before
        );
        assert_eq!(store.snapshots(&source()).unwrap().len(), 2);

        // A source record that is not EXECUTED is not a resume proof.
        let mut store = mem_store();
        setup(&mut store);
        executed_to(&mut store, &destination());
        store.remove_record(&destination()).unwrap();
        store
            .set_record_state(&source(), STATE_PREPARED, b"")
            .unwrap();
        let before = store.plan().mutations();
        assert_eq!(paired_commit(&mut store, b"src"), -libc::EINVAL);
        assert_eq!(store.plan().mutations(), before);
        assert!(store.header_present(&source()).unwrap());
    }

    #[test]
    fn format1_commit_reports_a_k3_header_removal_error_v1_3() {
        // V1-3: the header-removal error is reported, never replaced by the
        // (successful) TMAP result. The name is already gone from Q2, so only
        // the leftover header object stays behind.
        let mut store = mem_store();
        setup(&mut store);
        executed_to(&mut store, &destination());
        store.set_legacy_remove_errno(Some(-libc::EIO));
        assert_eq!(paired_commit(&mut store, b"src"), -libc::EIO);
        assert!(store.header_present(&source()).unwrap());
        assert!(!store.name_listed(&source()).unwrap());
        assert!(store.read_record(&destination()).unwrap().is_none());
        assert_eq!(store.snapshots(&destination()).unwrap().len(), 2);
    }

    #[test]
    fn format1_abort_runs_b4_b5_b7_b9_b10_b12() {
        let mut store = mem_store();
        setup(&mut store);
        let before = executed_to(&mut store, &destination());
        // B5's boundary is the destination ID mapped from the greatest source
        // snapshot ID (V1 has no parent, so the map is the whole structure).
        let boundary = rustyrbd::migration_revert::revert_boundary(
            &store.read_record(&destination()).unwrap().unwrap(),
        );
        let mutations = store.plan().mutations();
        assert_eq!(paired_abort(&mut store, b"src"), 0);
        // B4 x2, B5, B7 x2, B9, B10, B12. B6/B8/B11/B13 are skipped.
        assert_eq!(store.plan().mutations() - mutations, 8);
        assert_aborted(&mut store, &destination());
        // B5 reverted the destination delta into the v1 source HEAD.
        let reverts = store.reverts();
        assert_eq!(reverts.len(), 1);
        assert_eq!(reverts[0].source, source());
        assert_eq!(reverts[0].destination, destination());
        assert!(boundary.is_some());
        assert_eq!(reverts[0].boundary, boundary);
        // B12 restored the ordinary magic; the rest of the header is the one
        // written before the prepare.
        let header = store.legacy_header_bytes(&source()).unwrap().unwrap();
        assert_fixed_header(&header, &before, 0);
        // A re-run is not migrating.
        assert_eq!(paired_abort(&mut store, b"src"), -libc::EINVAL);
    }

    #[test]
    fn format1_abort_crash_points_match_the_v1_table() {
        let destination = destination_named(b"dst");
        let mutations = {
            let mut store = mem_store();
            setup(&mut store);
            executed_to(&mut store, &destination);
            let before = store.plan().mutations();
            assert_eq!(paired_abort(&mut store, b"src"), 0);
            store.plan().mutations() - before
        };
        assert_eq!(mutations, 8);

        for k in 0..=mutations {
            let mut store = mem_store();
            setup(&mut store);
            let before = executed_to(&mut store, &destination);
            let crashing = Arc::new(FaultPlan::crash_after(k));
            let mut run = store.reopen(&crashing);
            let crashed = paired_abort(&mut run, b"src");
            assert_eq!(
                crashed,
                if k < mutations { CRASH_ERRNO } else { 0 },
                "crash {k}"
            );
            // B12 restores the ordinary magic; every earlier stage keeps the
            // marker, and no abort stage rewrites the snapshot arrays.
            let magic = if k < mutations {
                RBD_MIGRATE_HEADER_TEXT.as_slice()
            } else {
                RBD_HEADER_TEXT.as_slice()
            };
            assert!(
                assert_crash_state(&mut run, &before, k, magic, false),
                "crash {k}"
            );
            match k {
                // B4 x2, B5, B7 x2, B9, B10: the source stays; its name comes
                // back at the last of these.
                0..=6 => {
                    assert!(run.header_present(&source()).unwrap(), "crash {k}");
                    assert!(run.read_record(&source()).unwrap().is_some(), "crash {k}");
                }
                7 => {
                    // B10 done: the name is listed again, the destination gone.
                    assert!(run.name_listed(&source()).unwrap());
                    assert!(!run.header_present(&destination).unwrap());
                    assert!(run.read_record(&source()).unwrap().is_some());
                }
                _ => assert_aborted(&mut run, &destination),
            }
            // The revert runs once, at B5, and never after the destination is
            // gone.
            assert_eq!(run.reverts().len(), usize::from(k >= 3), "crash {k}");

            let resume = Arc::new(FaultPlan::none());
            let mut rerun = store.reopen(&resume);
            let status = paired_abort(&mut rerun, b"src");
            if k < mutations {
                assert_eq!(status, 0, "resume after crash {k} (crashed {crashed})");
                assert_aborted(&mut rerun, &destination);
            } else {
                assert_eq!(status, -libc::EINVAL, "re-run after the last mutation");
            }
        }
    }

    #[test]
    fn format1_abort_after_b10_is_idempotent() {
        // R3 does not apply: the TMAP SET is idempotent, so a re-run after B10
        // continues at B12 instead of failing `-ENOENT`.
        let mut store = mem_store();
        setup(&mut store);
        executed_to(&mut store, &destination());
        let crashing = Arc::new(FaultPlan::crash_after(7));
        let mut run = store.reopen(&crashing);
        assert_eq!(paired_abort(&mut run, b"src"), CRASH_ERRNO);
        assert!(run.name_listed(&source()).unwrap());
        assert!(run.read_record(&source()).unwrap().is_some());

        let resume = Arc::new(FaultPlan::none());
        let mut run = store.reopen(&resume);
        assert_eq!(paired_abort(&mut run, b"src"), 0);
        assert_aborted(&mut run, &destination());
        // The re-run performed B12 only.
        assert_eq!(resume.mutations(), 1);
    }

    #[test]
    fn format1_commit_and_abort_skip_the_mirror_stages_in_a_pool_mode_pool() {
        // V1-4/OPEN-1: a format-1 source inherits features 0, so neither the
        // source nor the destination has JOURNALING; the mirror enable is
        // skipped instead of failing `-ENOENT` after the durable work.
        for abort in [false, true] {
            let mut store = mem_store();
            setup(&mut store);
            executed_to(&mut store, &destination());
            store.set_pool_mirror_mode(PoolMode::Pool).unwrap();
            let status = if abort {
                paired_abort(&mut store, b"src")
            } else {
                paired_commit(&mut store, b"src")
            };
            assert_eq!(status, 0, "abort {abort}");
            assert!(
                store.mirror_enables().is_empty(),
                "no mirror enable (abort {abort})"
            );
        }
    }

    #[test]
    fn format1_terminal_resolution_opens_the_source_by_name() {
        // Status by destination name: the destination is the first-opened
        // record and the peer is the format-1 source (empty ID, by name).
        let mut store = mem_store();
        setup(&mut store);
        executed_to(&mut store, &destination());
        let observed =
            resolve_terminal_endpoints(&mut store, POOL, b"", b"src", TerminalEndpoint::Status)
                .unwrap();
        assert_eq!(observed.invocation, Invocation::DestinationName);
        assert_eq!(observed.source.image.format, ImageFormat::V1);
        assert!(observed.source.image.id.is_empty());
        assert_eq!(observed.source.image.name, b"src".to_vec());
        // Q2 unlinked the format-1 name; the destination owns it.
        assert!(!observed.source.name_listed);
        assert_eq!(observed.destination.image.format, ImageFormat::V2);
        assert_eq!(
            observed.source.record.as_ref().unwrap().state,
            STATE_EXECUTED
        );

        // Abort by source name with a distinct destination name resolves the
        // unlinked format-1 source through its header object.
        let mut store = mem_store();
        setup(&mut store);
        executed_to(&mut store, &destination_named(b"dst"));
        let observed =
            resolve_terminal_endpoints(&mut store, POOL, b"", b"src", TerminalEndpoint::Abort)
                .unwrap();
        assert_eq!(observed.invocation, Invocation::SourceName);
        assert_eq!(observed.source.image.format, ImageFormat::V1);
        assert_eq!(observed.destination.image.name, b"dst".to_vec());

        // An ordinary format-1 header (no marker) is not migrating.
        let mut store = mem_store();
        setup(&mut store);
        assert_eq!(
            resolve_terminal_endpoints(&mut store, POOL, b"", b"src", TerminalEndpoint::Status),
            Err(-libc::EINVAL)
        );
        // A name without any header is still `-ENOENT`.
        assert_eq!(
            resolve_terminal_endpoints(&mut store, POOL, b"", b"absent", TerminalEndpoint::Status),
            Err(-libc::ENOENT)
        );
    }

    #[test]
    fn format1_abort_after_q3_restores_the_name_and_the_marker() {
        // Q3 crash: name gone, SRC PREPARING, no destination. The public abort
        // resolves the source by name and runs B10/B12.
        let mut store = mem_store();
        setup(&mut store);
        let before = store.legacy_header_bytes(&source()).unwrap().unwrap();
        let crashing = Arc::new(FaultPlan::crash_after(2));
        let mut run = store.reopen(&crashing);
        assert_eq!(prepare(&mut run), CRASH_ERRNO);
        assert!(!run.name_listed(&source()).unwrap());
        assert!(!run.header_present(&destination()).unwrap());

        let resume = Arc::new(FaultPlan::none());
        let mut run = store.reopen(&resume);
        assert_eq!(paired_abort(&mut run, b"src"), 0);
        assert!(run.name_listed(&source()).unwrap());
        assert!(run.read_record(&source()).unwrap().is_none());
        let header = run.legacy_header_bytes(&source()).unwrap().unwrap();
        assert_eq!(&header[..RBD_HEADER_TEXT.len()], RBD_HEADER_TEXT.as_slice());
        assert_fixed_header(&header, &before, 0);
    }

    #[test]
    fn format1_source_reader_lists_the_header_snapshots_ascending() {
        // The header array is newest first; the reader lists revisions
        // ascending by ID with their own stored sizes (spec "Execute source
        // reader"), so a format-1 source maps 1:1 onto `snap_seqs`.
        let mut store = mem_store();
        setup(&mut store);
        let header = store.legacy_header_bytes(&source()).unwrap().unwrap();
        let decoded = rustyrbd::LegacyHeader::decode(&header).unwrap();
        assert_eq!(
            decoded
                .snapshots
                .iter()
                .map(|snapshot| snapshot.id)
                .collect::<Vec<_>>(),
            vec![12, 11]
        );
        // `LegacyHead::snapshots` is the `snap_list` reply, newest first.
        let listed: Vec<rustyrbd::SnapshotInfo> = decoded
            .snapshots
            .iter()
            .map(rustyrbd::LegacySnapshot::as_snapshot_info)
            .collect();
        let snapshots = legacy_source_snapshots(&listed).unwrap();
        assert_eq!(
            snapshots
                .iter()
                .map(|snapshot| (snapshot.id, snapshot.name.clone(), snapshot.size))
                .collect::<Vec<_>>(),
            vec![
                (11, b"one".to_vec(), SNAPSHOT_ONE),
                (12, b"two".to_vec(), SNAPSHOT_TWO)
            ]
        );
    }

    #[test]
    fn format1_source_record_must_name_this_destination() {
        // The one SRC-record identity rule of the reader (ADR 0705 "Identity").
        let mut spec = MigrationSpec {
            header_type: HEADER_TYPE_SRC,
            pool_id: POOL,
            pool_namespace: b"ns".to_vec(),
            image_name: b"src".to_vec(),
            image_id: b"d".to_vec(),
            snap_seqs: Vec::new(),
            overlap: SOURCE_SIZE,
            flatten: false,
            mirroring: false,
            state: STATE_EXECUTED,
            state_description: Vec::new(),
            mirror_image_mode: MIRROR_IMAGE_MODE_JOURNAL,
            source_spec: Vec::new(),
        };
        assert!(source_record_names_destination(&spec, b"d", (POOL, b"ns")));
        assert!(!source_record_names_destination(&spec, b"x", (POOL, b"ns")));
        assert!(!source_record_names_destination(
            &spec,
            b"d",
            (POOL, b"other")
        ));
        assert!(!source_record_names_destination(
            &spec,
            b"d",
            (POOL + 1, b"ns")
        ));
        spec.header_type = HEADER_TYPE_DST;
        assert!(!source_record_names_destination(&spec, b"d", (POOL, b"ns")));
    }
}
#[cfg(test)]
mod import_codec_tests {
    use super::*;
    // --- WP-10a-w: the raw/qcow/file codecs through the import read path ---

    use rustyrbd::migration_source::{be16_at, be32_at, be64_at};

    use std::path::{Path, PathBuf};

    /// One unique temp dir, removed on drop.
    struct ImportTempDir(PathBuf);

    impl Drop for ImportTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    impl AsRef<Path> for ImportTempDir {
        fn as_ref(&self) -> &Path {
            &self.0
        }
    }

    fn import_temp_dir(name: &str) -> ImportTempDir {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("rbd-import-{name}-{n}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("temp dir");
        ImportTempDir(path)
    }

    fn import_file(dir: &ImportTempDir, name: &str, bytes: &[u8]) -> String {
        let path = dir.0.join(name);
        std::fs::write(&path, bytes).expect("fixture file");
        path.to_str().expect("utf-8 path").to_owned()
    }

    /// Spec vector 4: qcow2, `cluster_bits` 9, size 4096, L1 at 512 -> L2 at
    /// 1024, entry 0 = 1536, entry 1 = 1 (zero flag), data 512 x `0x5a`.
    fn qcow2_minimal() -> Vec<u8> {
        let mut file = vec![0u8; 2048];
        be32_at(&mut file, 0, 0x5146_49fb);
        be32_at(&mut file, 4, 2);
        be32_at(&mut file, 20, 9);
        be64_at(&mut file, 24, 4096);
        be32_at(&mut file, 36, 1);
        be64_at(&mut file, 40, 512);
        be64_at(&mut file, 512, 1024);
        be64_at(&mut file, 1024, 1536);
        be64_at(&mut file, 1032, 1);
        file[1536..2048].fill(0x5a);
        file
    }

    /// Spec vector 5: vector 4 plus one internal snapshot `snap1` whose L1
    /// covers cluster 0 with `0x6b`.
    fn qcow2_with_snapshot() -> Vec<u8> {
        let mut file = vec![0u8; 4096];
        be32_at(&mut file, 0, 0x5146_49fb);
        be32_at(&mut file, 4, 2);
        be32_at(&mut file, 20, 9);
        be64_at(&mut file, 24, 4096);
        be32_at(&mut file, 36, 1);
        be64_at(&mut file, 40, 512);
        be32_at(&mut file, 60, 1); // nb_snapshots
        be64_at(&mut file, 64, 2048); // snapshots_offset
        be64_at(&mut file, 512, 1024);
        be64_at(&mut file, 1024, 1536);
        be64_at(&mut file, 1032, 1);
        file[1536..2048].fill(0x5a);
        // Snapshot header at 2048: L1 2560, l1_size 1, id 1, name 5,
        // extra_data 16 (disk_size at +8).
        be64_at(&mut file, 2048, 2560);
        be32_at(&mut file, 2056, 1);
        be16_at(&mut file, 2060, 1);
        be16_at(&mut file, 2062, 5);
        be32_at(&mut file, 2084, 16);
        be64_at(&mut file, 2096, 4096); // extra data + 8: disk_size
        file[2104] = b'1';
        file[2105..2110].copy_from_slice(b"snap1");
        be64_at(&mut file, 2560, 3072);
        be64_at(&mut file, 3072, 3584);
        file[3584..4096].fill(0x6b);
        file
    }

    /// Spec vector 6: qcow v1, size 4096, L1 at 512 -> L2 at 1024, entry 0 =
    /// 1536, data 512 x `0x76`.
    fn qcow_v1_minimal() -> Vec<u8> {
        let mut file = vec![0u8; 2048];
        be32_at(&mut file, 0, 0x5146_49fb);
        be32_at(&mut file, 4, 1);
        be64_at(&mut file, 24, 4096);
        file[32] = 9; // cluster_bits
        file[33] = 6; // l2_bits
        be64_at(&mut file, 40, 512);
        be64_at(&mut file, 512, 1024);
        be64_at(&mut file, 1024, 1536);
        file[1536..2048].fill(0x76);
        file
    }

    fn file_stream(path: &str) -> String {
        format!(r#"{{"type":"file","file_path":"{path}"}}"#)
    }

    fn raw_spec(head: &str, snapshots: &[(Option<&str>, &str)]) -> String {
        let mut spec = format!(r#"{{"type":"raw","stream":{}}}"#, file_stream(head));
        if !snapshots.is_empty() {
            let entries: Vec<String> = snapshots
                .iter()
                .map(|(name, path)| match name {
                    Some(name) => format!(
                        r#"{{"type":"raw","name":"{name}","stream":{}}}"#,
                        file_stream(path)
                    ),
                    None => format!(r#"{{"type":"raw","stream":{}}}"#, file_stream(path)),
                })
                .collect();
            spec = format!(
                r#"{{"type":"raw","stream":{},"snapshots":[{}]}}"#,
                file_stream(head),
                entries.join(",")
            );
        }
        spec
    }

    fn qcow_spec(path: &str) -> String {
        format!(r#"{{"type":"qcow","stream":{}}}"#, file_stream(path))
    }

    /// The codec tests open without a cluster: no monitor config key exists.
    struct NoConfigKeys;

    impl rustyrbd::migration_source::OpenContext for NoConfigKeys {
        fn config_key_get(&self, _key: &str) -> Result<Vec<u8>, i32> {
            Err(-libc::ENOENT)
        }
    }

    /// Open a codec source through the same dispatch prepare uses.
    fn open_import_codec(spec: &str) -> Result<ImportSource, c_int> {
        match parse_import_spec(spec.as_bytes())? {
            ImportSpecKind::Codec { canonical } => {
                CodecSource::open(&canonical, &NoConfigKeys, None).map(ImportSource::Codec)
            }
            ImportSpecKind::Native(_) => panic!("expected a codec spec"),
        }
    }

    /// The geometry prepare writes to the destination: the source HEAD size
    /// and the source snapshot sizes.
    fn prepared_geometry(source: &ImportSource) -> ImportGeometry {
        ImportGeometry {
            head_size: source.head_size(),
            snapshots: source
                .snapshots()
                .iter()
                .map(|snapshot| (snapshot.id, snapshot.size))
                .collect(),
        }
    }

    /// Read one whole revision in `chunk`-sized calls (execute reads object
    /// extents, not one image-wide buffer).
    fn read_revision_chunked(
        source: &ImportSource,
        geometry: &ImportGeometry,
        revision: u64,
        size: usize,
        chunk: usize,
    ) -> Vec<u8> {
        let mut session = source.read_session_with_head(geometry, ImportSourceRevision::Head);
        let mut output = vec![0u8; size];
        let mut at = 0usize;
        while at < size {
            let end = (at + chunk).min(size);
            session
                .read_revision(revision, at as u64, &mut output[at..end])
                .expect("revision read");
            at = end;
        }
        output
    }

    #[test]
    fn codec_raw_import_reads_every_revision_from_its_own_stream() {
        let dir = import_temp_dir("raw");
        let head = import_file(&dir, "head.bin", &[0x48; 1024]);
        let s1 = import_file(&dir, "s1.bin", &[0x41; 512]);
        let s2 = import_file(&dir, "s2.bin", &[0x42; 2048]);
        let spec = raw_spec(
            &head,
            &[(Some("snap1"), s1.as_str()), (Some("snap2"), s2.as_str())],
        );
        let source = open_import_codec(&spec).expect("prepare-time open");
        assert_eq!(source.head_size(), 1024);
        assert_eq!(
            source
                .snapshots()
                .iter()
                .map(|snapshot| (snapshot.id, snapshot.name.clone(), snapshot.size))
                .collect::<Vec<_>>(),
            vec![(1, b"snap1".to_vec(), 512), (2, b"snap2".to_vec(), 2048)]
        );
        let geometry = prepared_geometry(&source);
        // Destination ids are allocated in ascending source-id order.
        let snap_seqs = [(1u64, 11u64), (2, 21)];
        assert_eq!(geometry.head_size, 1024);
        assert_eq!(geometry.snapshots, vec![(1, 512), (2, 2048)]);

        let head_bytes = read_revision_chunked(
            &source,
            &geometry,
            opwire::NOSNAP,
            geometry.head_size as usize,
            300,
        );
        assert_eq!(head_bytes, vec![0x48; 1024]);
        for (source_id, expected) in [(1u64, vec![0x41u8; 512]), (2, vec![0x42u8; 2048])] {
            let size = geometry
                .snapshots
                .iter()
                .find_map(|(id, size)| (*id == source_id).then_some(*size))
                .unwrap();
            let bytes = read_revision_chunked(&source, &geometry, source_id, size as usize, 300);
            assert_eq!(bytes, expected, "snapshot {source_id}");
        }
        // The mapped destination ids carry the same revisions.
        assert_eq!(snap_seqs, [(1, 11), (2, 21)]);

        // A read that starts before the revision end and runs past it keeps
        // the prepared prefix and zero-fills the tail.
        let mut session = source.read_session_with_head(&geometry, ImportSourceRevision::Head);
        let mut tail = vec![0x7fu8; 1500];
        session
            .read_revision(opwire::NOSNAP, 1000, &mut tail)
            .unwrap();
        assert_eq!(&tail[..24], &[0x48u8; 24]);
        assert!(tail[24..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn codec_raw_import_generates_a_uuid_for_an_unnamed_snapshot() {
        let dir = import_temp_dir("raw-uuid");
        let head = import_file(&dir, "head.bin", &[0x48; 64]);
        let s1 = import_file(&dir, "s1.bin", &[0x41; 64]);
        let spec = raw_spec(&head, &[(None, s1.as_str())]);
        let source = open_import_codec(&spec).expect("open");
        let name = &source.snapshots()[0].name;
        assert_eq!(name.len(), 36);
        assert_eq!(name.iter().filter(|byte| **byte == b'-').count(), 4);
        assert!(name.iter().all(|byte| {
            *byte == b'-' || (byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        }));
        // A second prepare generates a different name.
        let again = open_import_codec(&spec).expect("open again");
        assert_ne!(&again.snapshots()[0].name, name);
    }

    #[test]
    fn codec_qcow2_minimal_reads_data_zero_and_unallocated_clusters() {
        let dir = import_temp_dir("qcow2");
        let path = import_file(&dir, "qcow2.img", &qcow2_minimal());
        let source = open_import_codec(&qcow_spec(&path)).expect("open");
        assert_eq!(source.head_size(), 4096);
        assert!(source.snapshots().is_empty());
        let geometry = prepared_geometry(&source);
        let bytes = read_revision_chunked(&source, &geometry, opwire::NOSNAP, 4096, 700);
        assert_eq!(&bytes[..512], &[0x5au8; 512]);
        assert!(bytes[512..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn codec_qcow2_internal_snapshot_has_its_own_l1() {
        let dir = import_temp_dir("qcow2-snap");
        let path = import_file(&dir, "qcow2.img", &qcow2_with_snapshot());
        let source = open_import_codec(&qcow_spec(&path)).expect("open");
        assert_eq!(source.head_size(), 4096);
        assert_eq!(
            source
                .snapshots()
                .iter()
                .map(|snapshot| (snapshot.id, snapshot.name.clone(), snapshot.size))
                .collect::<Vec<_>>(),
            vec![(1, b"snap1".to_vec(), 4096)]
        );
        let geometry = prepared_geometry(&source);
        let head = read_revision_chunked(&source, &geometry, opwire::NOSNAP, 4096, 512);
        assert_eq!(&head[..512], &[0x5au8; 512]);
        assert!(head[512..].iter().all(|byte| *byte == 0));
        let snapshot = read_revision_chunked(&source, &geometry, 1, 4096, 512);
        assert_eq!(&snapshot[..512], &[0x6bu8; 512]);
        assert!(snapshot[512..].iter().all(|byte| *byte == 0));
    }

    /// A qcow2 container that ends right after its L2 table: every cluster is
    /// unallocated or zero-flagged, so the read path resolves them from the
    /// tables and never reads a data cluster. A destination object for this
    /// revision would be all zeroes and is not written.
    #[test]
    fn codec_qcow_unallocated_clusters_are_read_as_zeroes_without_data() {
        let dir = import_temp_dir("qcow-unallocated");
        let mut file = vec![0u8; 1536];
        be32_at(&mut file, 0, 0x5146_49fb);
        be32_at(&mut file, 4, 2);
        be32_at(&mut file, 20, 9);
        be64_at(&mut file, 24, 4096);
        be32_at(&mut file, 36, 1);
        be64_at(&mut file, 40, 512);
        be64_at(&mut file, 512, 1024);
        // Entry 0 stays 0 (unallocated), entry 1 is the zero flag.
        be64_at(&mut file, 1032, 1);
        let path = import_file(&dir, "unallocated.img", &file);
        let source = open_import_codec(&qcow_spec(&path)).expect("open");
        let geometry = prepared_geometry(&source);
        let ImportSource::Codec(codec) = &source else {
            panic!("codec source");
        };
        // A qcow revision reports no stream-level zeroes: its L2 tables
        // decide, and the read path never touches an unallocated cluster.
        assert_eq!(
            codec.zeroed_extents(rustyrbd::migration_source::CEPH_NOSNAP),
            Ok(Vec::new())
        );
        let bytes = read_revision_chunked(&source, &geometry, opwire::NOSNAP, 4096, 512);
        assert!(bytes.iter().all(|byte| *byte == 0));
    }

    /// The later revision (HEAD) has an explicit zero cluster where the
    /// older snapshot holds data: HEAD reads as zeroes and the snapshot
    /// keeps its bytes, so the destination HEAD is zero there while the
    /// snapshot revision keeps its object.
    #[test]
    fn codec_qcow_head_zero_cluster_over_a_snapshot_reads_zero() {
        let dir = import_temp_dir("qcow-zero-over-snap");
        let mut file = vec![0u8; 4096];
        be32_at(&mut file, 0, 0x5146_49fb);
        be32_at(&mut file, 4, 2);
        be32_at(&mut file, 20, 9);
        be64_at(&mut file, 24, 4096);
        be32_at(&mut file, 36, 1);
        be64_at(&mut file, 40, 512);
        be32_at(&mut file, 60, 1); // nb_snapshots
        be64_at(&mut file, 64, 2048); // snapshots_offset
        be64_at(&mut file, 512, 1024);
        // HEAD cluster 0 is the explicit zero flag; the rest is unallocated.
        be64_at(&mut file, 1024, 1);
        // Snapshot `snap1` at 2048: L1 2560, l1_size 1, id 1, name 5,
        // extra_data 16 (disk_size at +8).
        be64_at(&mut file, 2048, 2560);
        be32_at(&mut file, 2056, 1);
        be16_at(&mut file, 2060, 1);
        be16_at(&mut file, 2062, 5);
        be32_at(&mut file, 2084, 16);
        be64_at(&mut file, 2096, 4096); // extra data + 8: disk_size
        file[2104] = b'1';
        file[2105..2110].copy_from_slice(b"snap1");
        be64_at(&mut file, 2560, 3072);
        be64_at(&mut file, 3072, 3584);
        file[3584..4096].fill(0x6b);
        let path = import_file(&dir, "zero-over-snap.img", &file);
        let source = open_import_codec(&qcow_spec(&path)).expect("open");
        let geometry = prepared_geometry(&source);
        let head = read_revision_chunked(&source, &geometry, opwire::NOSNAP, 4096, 512);
        assert!(head.iter().all(|byte| *byte == 0), "HEAD is zero");
        let snapshot = read_revision_chunked(&source, &geometry, 1, 4096, 512);
        assert_eq!(&snapshot[..512], &[0x6bu8; 512]);
        assert!(snapshot[512..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn codec_qcow_v1_minimal_reads_its_data_cluster() {
        let dir = import_temp_dir("qcow1");
        let path = import_file(&dir, "qcow1.img", &qcow_v1_minimal());
        let source = open_import_codec(&qcow_spec(&path)).expect("open");
        assert_eq!(source.head_size(), 4096);
        assert!(source.snapshots().is_empty());
        let geometry = prepared_geometry(&source);
        let bytes = read_revision_chunked(&source, &geometry, opwire::NOSNAP, 4096, 512);
        assert_eq!(&bytes[..512], &[0x76u8; 512]);
        assert!(bytes[512..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn codec_spec_and_format_errnos_match_the_spec_table() {
        let dir = import_temp_dir("errnos");
        let head = import_file(&dir, "head.bin", &[0; 512]);
        let missing = dir.0.join("absent.bin").to_string_lossy().into_owned();
        // Shared grammar and dispatch.
        for (spec, errno) in [
            ("{", rustyrbd::migration_source::EBADMSG),
            ("[1]", rustyrbd::migration_source::EBADMSG),
            ("null", rustyrbd::migration_source::EBADMSG),
            ("{}", rustyrbd::migration_source::EINVAL),
            (r#"{"type":5}"#, rustyrbd::migration_source::EINVAL),
            (r#"{"type":"http"}"#, rustyrbd::migration_source::ENOSYS),
            (r#"{"type":"s3"}"#, rustyrbd::migration_source::ENOSYS),
            (r#"{"type":"nbd"}"#, rustyrbd::migration_source::ENOSYS),
            (r#"{"type":"ftp"}"#, rustyrbd::migration_source::ENOSYS),
        ] {
            assert_eq!(open_import_codec(spec).err(), Some(errno), "spec {spec}");
        }
        // Raw snapshot rejections (vector 3) and file errors (vector 9).
        let raw =
            |extra: &str| format!(r#"{{"type":"raw","stream":{}{extra}}}"#, file_stream(&head));
        for (spec, errno) in [
            (
                raw(r#","snapshots":{}"#),
                rustyrbd::migration_source::EINVAL,
            ),
            (
                raw(r#","snapshots":[5]"#),
                rustyrbd::migration_source::EINVAL,
            ),
            (
                raw(r#","snapshots":[{"stream":{"type":"file","file_path":"/x"}}]"#),
                rustyrbd::migration_source::EINVAL,
            ),
            (
                raw(r#","snapshots":[{"type":"qcow","stream":{"type":"file","file_path":"/x"}}]"#),
                rustyrbd::migration_source::ENOSYS,
            ),
            (
                raw(
                    r#","snapshots":[{"type":"raw","name":7,"stream":{"type":"file","file_path":"/x"}}]"#,
                ),
                rustyrbd::migration_source::EINVAL,
            ),
            (
                raw(r#","snapshots":[{"type":"raw","name":"s"}]"#),
                rustyrbd::migration_source::EINVAL,
            ),
            (
                format!(r#"{{"type":"raw","stream":{}}}"#, file_stream(&missing)),
                rustyrbd::migration_source::ENOENT,
            ),
            (
                r#"{"type":"raw","stream":{"type":"file","file_path":5}}"#.to_owned(),
                rustyrbd::migration_source::EINVAL,
            ),
        ] {
            assert_eq!(open_import_codec(&spec).err(), Some(errno), "spec {spec}");
        }
    }

    #[test]
    fn codec_qcow_refusals_match_the_spec_table() {
        let dir = import_temp_dir("qcow-refusals");
        let write = |name: &str, bytes: &[u8]| import_file(&dir, name, bytes);
        let mut cases: Vec<(String, i32)> = Vec::new();
        let mut base = qcow2_minimal();
        base[0..4].copy_from_slice(&0x5146_49fcu32.to_be_bytes());
        cases.push((qcow_spec(&write("magic.img", &base)), -22));
        let mut base = qcow2_minimal();
        be32_at(&mut base, 4, 4);
        cases.push((qcow_spec(&write("version.img", &base)), -22));
        for (name, bits) in [("cluster8.img", 8u32), ("cluster22.img", 22)] {
            let mut base = qcow2_minimal();
            be32_at(&mut base, 20, bits);
            cases.push((qcow_spec(&write(name, &base)), -22));
        }
        let mut base = qcow2_minimal();
        be64_at(&mut base, 24, 4097);
        cases.push((qcow_spec(&write("size.img", &base)), -22));
        let mut base = qcow2_minimal();
        be32_at(&mut base, 32, 1);
        cases.push((qcow_spec(&write("crypt.img", &base)), -22));
        let mut base = qcow2_minimal();
        be32_at(&mut base, 36, 0);
        cases.push((qcow_spec(&write("l1size.img", &base)), -22));
        // Feature words are read for version 3 only; header_length > 104
        // makes compression_type visible.
        let v3 = |file: &mut Vec<u8>| {
            be32_at(file, 4, 3);
            be32_at(file, 100, 112);
        };
        let mut base = qcow2_minimal();
        v3(&mut base);
        base[104] = 1;
        cases.push((qcow_spec(&write("compression.img", &base)), -22));
        for (name, bit, errno) in [
            ("inc3.img", 3u64, -22),
            ("inc2.img", 2, -95),
            ("inc4.img", 4, -95),
            ("inc5.img", 5, -22),
        ] {
            let mut base = qcow2_minimal();
            v3(&mut base);
            be64_at(&mut base, 72, 1 << bit);
            cases.push((qcow_spec(&write(name, &base)), errno));
        }
        let mut base = qcow2_minimal();
        be64_at(&mut base, 8, 2048);
        be32_at(&mut base, 16, 8);
        cases.push((qcow_spec(&write("backing.img", &base)), -95));
        for (spec, errno) in cases {
            assert_eq!(open_import_codec(&spec).err(), Some(errno), "{spec}");
        }
        // Dirty (bit 0) and corrupt (bit 1) are accepted and ignored.
        for bit in [0u64, 1] {
            let mut base = qcow2_minimal();
            v3(&mut base);
            be64_at(&mut base, 72, 1 << bit);
            let path = write(&format!("dirty{bit}.img"), &base);
            let source = open_import_codec(&qcow_spec(&path)).expect("dirty accepted");
            assert_eq!(source.head_size(), 4096);
        }
    }

    #[test]
    fn codec_qcow_compressed_cluster_fails_its_read_with_einval() {
        let dir = import_temp_dir("qcow-compressed");
        let mut file = qcow2_minimal();
        be64_at(&mut file, 1024, (1 << 62) | 1536);
        let path = import_file(&dir, "compressed.img", &file);
        let source = open_import_codec(&qcow_spec(&path)).expect("prepare succeeds");
        let geometry = prepared_geometry(&source);
        let mut session = source.read_session_with_head(&geometry, ImportSourceRevision::Head);
        let mut output = [0u8; 512];
        assert_eq!(
            session.read_revision(opwire::NOSNAP, 0, &mut output),
            Err(-libc::EINVAL)
        );
    }

    #[test]
    fn codec_truncated_qcow_data_fails_at_execute_with_erange() {
        let dir = import_temp_dir("qcow-truncated");
        let mut file = qcow2_minimal();
        file.truncate(1024);
        let path = import_file(&dir, "truncated.img", &file);
        let source = open_import_codec(&qcow_spec(&path)).expect("prepare succeeds");
        let geometry = prepared_geometry(&source);
        let mut session = source.read_session_with_head(&geometry, ImportSourceRevision::Head);
        let mut output = [0u8; 512];
        assert_eq!(
            session.read_revision(opwire::NOSNAP, 0, &mut output),
            Err(-libc::ERANGE)
        );
    }

    #[test]
    fn codec_source_changed_after_prepare_behaves_per_the_file_contract() {
        let dir = import_temp_dir("changed");
        let head = import_file(&dir, "head.bin", &[0x48; 1024]);
        let s1 = import_file(&dir, "s1.bin", &[0x41; 512]);
        let spec = raw_spec(&head, &[(Some("snap1"), s1.as_str())]);
        let source = open_import_codec(&spec).expect("prepare");
        let geometry = prepared_geometry(&source);
        let persisted = match parse_import_spec(spec.as_bytes()).unwrap() {
            ImportSpecKind::Codec { canonical } => canonical,
            ImportSpecKind::Native(_) => unreachable!(),
        };
        drop(source);

        // A grown HEAD keeps the prepared size: the extra bytes are ignored.
        std::fs::write(&head, vec![0x49u8; 2048]).expect("grow");
        let source = open_import_codec(&persisted).expect("reopen");
        assert_eq!(source.head_size(), 2048);
        let mut session = source.read_session_with_head(&geometry, ImportSourceRevision::Head);
        let mut grown = vec![0u8; 1024];
        session
            .read_revision(opwire::NOSNAP, 0, &mut grown)
            .unwrap();
        assert_eq!(grown, vec![0x49u8; 1024]);

        // A truncated HEAD is read past EOF -> -ERANGE at execute.
        std::fs::write(&head, vec![0x48u8; 100]).expect("truncate");
        let source = open_import_codec(&persisted).expect("reopen");
        let mut session = source.read_session_with_head(&geometry, ImportSourceRevision::Head);
        let mut truncated = vec![0u8; 1024];
        assert_eq!(
            session.read_revision(opwire::NOSNAP, 0, &mut truncated),
            Err(-libc::ERANGE)
        );

        // A truncated snapshot stream fails the same way.
        std::fs::write(&s1, vec![0x41u8; 100]).expect("truncate snapshot");
        let source = open_import_codec(&persisted).expect("reopen");
        let mut session = source.read_session_with_head(&geometry, ImportSourceRevision::Head);
        let mut snapshot = vec![0u8; 512];
        assert_eq!(
            session.read_revision(1, 0, &mut snapshot),
            Err(-libc::ERANGE)
        );

        // Same-size content changes are torn, undetected: execute reads the
        // new bytes.
        std::fs::write(&head, vec![0x4au8; 1024]).expect("rewrite");
        let source = open_import_codec(&persisted).expect("reopen");
        let mut session = source.read_session_with_head(&geometry, ImportSourceRevision::Head);
        let mut rewritten = vec![0u8; 1024];
        session
            .read_revision(opwire::NOSNAP, 0, &mut rewritten)
            .unwrap();
        assert_eq!(rewritten, vec![0x4au8; 1024]);
    }

    #[test]
    fn validate_migration_backing_accepts_every_implemented_import_format() {
        let mut spec = MigrationSpec {
            header_type: MIGRATION_HEADER_TYPE_DST,
            pool_id: -1,
            pool_namespace: Vec::new(),
            image_name: Vec::new(),
            image_id: Vec::new(),
            snap_seqs: Vec::new(),
            overlap: 4096,
            flatten: true,
            mirroring: false,
            state: MIGRATION_STATE_PREPARED,
            state_description: Vec::new(),
            mirror_image_mode: MIRROR_IMAGE_MODE_JOURNAL,
            source_spec: Vec::new(),
        };
        for source_spec in [
            r#"{"type":"native","image_name":"i","pool_name":"rbd","snap_name":"s"}"#,
            r#"{"type":"raw","stream":{"type":"file","file_path":"/x"}}"#,
            r#"{"type":"qcow","stream":{"type":"file","file_path":"/x"}}"#,
        ] {
            spec.source_spec = source_spec.as_bytes().to_vec();
            assert_eq!(validate_migration_backing(&spec), Ok(()), "{source_spec}");
        }
        for source_spec in [r#"{"type":"http","url":"https://x"}"#, "{}"] {
            spec.source_spec = source_spec.as_bytes().to_vec();
            assert!(validate_migration_backing(&spec).is_err(), "{source_spec}");
        }
    }
}

#[cfg(test)]
mod recovery_tests {
    //! Operator recovery of the R9 state (spec R9a, OQ 177) over the in-memory
    //! fault store: both flags, the report mode, every refusal and one crash
    //! point per durable mutation.

    use super::*;
    use rustyrbd::fault_plan::FaultPlan;
    use rustyrbd::migration_mem::MigrationMemStore;
    use rustyrbd::migration_store::{MigrationCommitStore, MigrationStore, MigrationStoreRead};
    use rustyrbd::migration_terminal::{
        Recovery, STATE_ABORTING, STATE_EXECUTED, STATE_EXECUTING, STATE_PREPARED, STATE_PREPARING,
        TRASH_STATE_NORMAL, TrashEntry,
    };
    use std::sync::Arc;

    const TEST_FEATURES: u64 = 1; // LAYERING

    fn mem_store() -> MigrationMemStore {
        MigrationMemStore::new(&Arc::new(FaultPlan::none()))
    }

    fn source() -> ImageRef {
        ImageRef {
            format: ImageFormat::V2,
            pool_id: 7,
            namespace: Vec::new(),
            name: b"src".to_vec(),
            id: b"s".to_vec(),
        }
    }

    fn destination() -> ImageRef {
        ImageRef {
            format: ImageFormat::V2,
            pool_id: 7,
            namespace: Vec::new(),
            name: b"dst".to_vec(),
            id: b"d".to_vec(),
        }
    }

    fn src_record(state: u8) -> MigrationRecord {
        MigrationRecord {
            header_type: HEADER_TYPE_SRC,
            pool_id: 7,
            pool_namespace: Vec::new(),
            image_name: b"dst".to_vec(),
            image_id: b"d".to_vec(),
            snap_seqs: BTreeMap::new(),
            overlap: 0,
            flatten: false,
            mirroring: false,
            state,
            state_description: Vec::new(),
            mirror_image_mode: MIRROR_MODE_JOURNAL,
            source_spec: Vec::new(),
        }
    }

    fn dst_record(state: u8) -> MigrationRecord {
        MigrationRecord {
            header_type: HEADER_TYPE_DST,
            pool_id: 7,
            pool_namespace: Vec::new(),
            image_name: b"src".to_vec(),
            image_id: b"s".to_vec(),
            snap_seqs: BTreeMap::new(),
            overlap: 0,
            flatten: false,
            mirroring: false,
            state,
            state_description: Vec::new(),
            mirror_image_mode: MIRROR_MODE_JOURNAL,
            source_spec: Vec::new(),
        }
    }

    /// AC1: the Q2 trash move unlinked the source name; the classic abort that
    /// produced the R9 state wrote source ABORTING, and the destination carries
    /// no record.
    fn setup_r9(store: &mut MigrationMemStore, source_state: u8, destination_header: bool) {
        let (source, destination) = (source(), destination());
        store.create_image(&source, TEST_FEATURES).unwrap();
        store.add_snapshot(&source, 100, b"one").unwrap();
        store.add_snapshot(&source, 200, b"two").unwrap();
        store.directory_remove(b"src", b"s").unwrap();
        store.remove_id_object(&source).unwrap();
        store
            .trash_add(&TrashEntry {
                id: b"s".to_vec(),
                name: b"src".to_vec(),
                source: TRASH_SOURCE_MIGRATION,
                state: TRASH_STATE_NORMAL,
            })
            .unwrap();
        store
            .write_record(&source, &src_record(source_state))
            .unwrap();
        if destination_header {
            store.create_image(&destination, TEST_FEATURES).unwrap();
            store.add_snapshot(&destination, 11, b"one").unwrap();
            store.add_snapshot(&destination, 12, b"two").unwrap();
        }
    }

    fn recover(
        store: &mut MigrationMemStore,
        name: &[u8],
        recovery: Recovery,
    ) -> Result<MigrationRecovery, c_int> {
        recover_on_store(store, 7, b"", name, recovery, |_, _| Ok(()))
    }

    fn planned(report: &MigrationRecovery, recovery: Recovery) -> Vec<Stage> {
        match recovery {
            Recovery::KeepDestination => {
                report.keep_destination.as_ref().unwrap().stages().to_vec()
            }
            Recovery::KeepSource => report.keep_source.as_ref().unwrap().stages().to_vec(),
        }
    }

    #[test]
    fn keep_destination_finishes_the_commit() {
        let mut store = mem_store();
        setup_r9(&mut store, STATE_ABORTING, true);
        let report = recover(&mut store, b"src", Recovery::KeepDestination).unwrap();
        assert_eq!(
            planned(&report, Recovery::KeepDestination),
            vec![Stage::K2, Stage::K3, Stage::K4]
        );
        let (source, destination) = (source(), destination());
        assert!(!store.header_present(&source).unwrap());
        assert!(store.trash_list().unwrap().is_empty());
        assert!(store.header_present(&destination).unwrap());
        assert!(store.read_record(&destination).unwrap().is_none());
        assert_eq!(
            store
                .snapshots(&destination)
                .unwrap()
                .iter()
                .map(|snapshot| snapshot.id)
                .collect::<Vec<_>>(),
            vec![11, 12]
        );
        assert_eq!(store.directory_get(b"dst").unwrap(), Some(b"d".to_vec()));
        // A completed recovery writes nothing on the next attempt.
        let before = store.plan().mutations();
        assert!(recover(&mut store, b"dst", Recovery::KeepDestination).is_err());
        assert_eq!(store.plan().mutations(), before);
    }

    #[test]
    fn keep_source_finishes_the_abort() {
        let mut store = mem_store();
        setup_r9(&mut store, STATE_ABORTING, true);
        let report = recover(&mut store, b"src", Recovery::KeepSource).unwrap();
        assert_eq!(
            planned(&report, Recovery::KeepSource),
            vec![Stage::B7, Stage::B9, Stage::B10, Stage::B12]
        );
        let (source, destination) = (source(), destination());
        assert_eq!(store.directory_get(b"src").unwrap(), Some(b"s".to_vec()));
        assert!(store.trash_list().unwrap().is_empty());
        assert!(store.read_record(&source).unwrap().is_none());
        assert_eq!(
            store.image_features(&source).unwrap() & FEATURE_MIGRATING,
            0
        );
        assert!(store.reverts().is_empty());
        assert_eq!(store.snapshots(&source).unwrap().len(), 2);
        assert!(!store.header_present(&destination).unwrap());
        assert!(!store.id_object_present(&destination).unwrap());
        assert_eq!(store.directory_get(b"dst").unwrap(), None);
        // B12 removed the latch: nothing resumes.
        assert!(recover(&mut store, b"src", Recovery::KeepSource).is_err());
    }

    #[test]
    fn the_report_names_the_case_and_writes_nothing() {
        let mut store = mem_store();
        setup_r9(&mut store, STATE_ABORTING, true);
        let before = store.plan().mutations();
        let report = recovery_report_on_store(&mut store, 7, b"", b"src").unwrap();
        assert_eq!(
            store.plan().mutations(),
            before,
            "the report writes nothing"
        );
        assert_eq!(
            rustyrbd::migration_terminal::recovery_state(&report.observation),
            Some(rustyrbd::migration_terminal::RecoveryState::Ambiguous)
        );
        assert_eq!(
            report.keep_destination.as_ref().unwrap().stages(),
            &[Stage::K2, Stage::K3, Stage::K4]
        );
        assert_eq!(
            report.keep_source.as_ref().unwrap().stages(),
            &[Stage::B7, Stage::B9, Stage::B10, Stage::B12]
        );
        // Naming the ordinary destination reaches the same pair.
        let by_destination = recovery_report_on_store(&mut store, 7, b"", b"dst").unwrap();
        assert_eq!(
            by_destination.observation.invocation,
            Invocation::DestinationName
        );
        assert!(by_destination.keep_source.is_ok());
    }

    #[test]
    fn every_state_outside_ac1_and_ac2_is_refused_without_a_write() {
        // A live migration: the destination still carries a record.
        let mut store = mem_store();
        setup_r9(&mut store, STATE_ABORTING, true);
        store
            .write_record(&destination(), &dst_record(STATE_ABORTING))
            .unwrap();
        let before = store.plan().mutations();
        assert_eq!(
            recover(&mut store, b"src", Recovery::KeepSource).unwrap_err(),
            -libc::EINVAL
        );
        assert_eq!(store.plan().mutations(), before, "a refusal never writes");

        // Only ABORTING is the R9 latch; PREPARING is the D8 abort's state.
        for state in [
            STATE_PREPARING,
            STATE_PREPARED,
            STATE_EXECUTING,
            STATE_EXECUTED,
        ] {
            let mut store = mem_store();
            setup_r9(&mut store, state, true);
            let before = store.plan().mutations();
            assert_eq!(
                recover(&mut store, b"src", Recovery::KeepDestination).unwrap_err(),
                -libc::EINVAL,
                "state {state}"
            );
            assert_eq!(
                recover(&mut store, b"src", Recovery::KeepSource).unwrap_err(),
                -libc::EINVAL,
                "state {state}"
            );
            assert_eq!(store.plan().mutations(), before);
        }

        // Without the MIGRATION entry the parked name no longer resolves.
        let mut store = mem_store();
        setup_r9(&mut store, STATE_ABORTING, true);
        store.trash_remove(&source()).unwrap();
        assert_eq!(
            recover(&mut store, b"src", Recovery::KeepSource).unwrap_err(),
            -libc::ENOENT
        );

        // Nothing to keep: the destination header is absent.
        let mut store = mem_store();
        setup_r9(&mut store, STATE_ABORTING, false);
        assert_eq!(
            recover(&mut store, b"src", Recovery::KeepDestination).unwrap_err(),
            -libc::ENOENT
        );

        // An ordinary name that no MIGRATION entry references.
        let mut store = mem_store();
        store.create_image(&destination(), TEST_FEATURES).unwrap();
        assert_eq!(
            recover(&mut store, b"dst", Recovery::KeepSource).unwrap_err(),
            -libc::EINVAL
        );
        assert_eq!(
            recover(&mut store, b"missing", Recovery::KeepSource).unwrap_err(),
            -libc::ENOENT
        );
    }

    #[test]
    fn ac2_retires_the_stale_entry_and_refuses_keep_source() {
        // Post-K3: the source header is gone, only its MIGRATION entry is left.
        let mut store = mem_store();
        setup_r9(&mut store, STATE_ABORTING, true);
        store.remove_image(&source(), true, &mut |_, _| 0).unwrap();
        let report = recovery_report_on_store(&mut store, 7, b"", b"src").unwrap();
        assert_eq!(
            rustyrbd::migration_terminal::recovery_state(&report.observation),
            Some(rustyrbd::migration_terminal::RecoveryState::CommitInProgress)
        );
        assert_eq!(
            report.keep_destination.as_ref().unwrap().stages(),
            &[Stage::K4]
        );
        assert_eq!(report.keep_source.err(), Some(-libc::ENOENT));
        let finished = recover(&mut store, b"src", Recovery::KeepDestination).unwrap();
        assert_eq!(
            planned(&finished, Recovery::KeepDestination),
            vec![Stage::K4]
        );
        assert!(store.trash_list().unwrap().is_empty());
    }

    /// One crash point per mutation, then the same command line again.
    #[test]
    fn crash_points_converge_for_both_flags() {
        for recovery in [Recovery::KeepDestination, Recovery::KeepSource] {
            let keep_destination = recovery == Recovery::KeepDestination;
            let mut probe = mem_store();
            setup_r9(&mut probe, STATE_ABORTING, true);
            let before = probe.plan().mutations();
            recover(&mut probe, b"src", recovery).unwrap();
            let total = probe.plan().mutations() - before;
            assert!(total > 0);
            for crash in 0..=total {
                let setup = Arc::new(FaultPlan::none());
                let mut store = MigrationMemStore::new(&setup);
                setup_r9(&mut store, STATE_ABORTING, true);
                let crashing = Arc::new(FaultPlan::crash_after(crash));
                let mut run = store.reopen(&crashing);
                let _ = recover(&mut run, b"src", recovery);
                // I3: a crash never degrades the copy the operator keeps.
                if keep_destination {
                    assert!(
                        run.header_present(&destination()).unwrap(),
                        "{recovery:?} crash {crash}"
                    );
                    assert!(
                        run.read_record(&destination()).unwrap().is_none(),
                        "{recovery:?} crash {crash}"
                    );
                }
                let resume = Arc::new(FaultPlan::none());
                let mut run = store.reopen(&resume);
                let _ = recover(&mut run, b"src", recovery);
                if keep_destination {
                    assert!(!run.header_present(&source()).unwrap(), "crash {crash}");
                    assert!(run.trash_list().unwrap().is_empty(), "crash {crash}");
                    assert!(run.header_present(&destination()).unwrap(), "crash {crash}");
                } else {
                    assert_eq!(
                        run.directory_get(b"src").unwrap(),
                        Some(b"s".to_vec()),
                        "{recovery:?} crash {crash}"
                    );
                    assert!(
                        !run.header_present(&destination()).unwrap(),
                        "crash {crash}"
                    );
                    assert!(
                        run.read_record(&source()).unwrap().is_none(),
                        "crash {crash}"
                    );
                    assert!(run.trash_list().unwrap().is_empty(), "crash {crash}");
                    assert!(run.reverts().is_empty(), "crash {crash}");
                }
            }
        }
    }
}
