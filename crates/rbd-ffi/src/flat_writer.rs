// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Watched synchronous writes and copyup for supported image heads.
//!
//! Locking, object maps and fast-diff are admitted independently. Special
//! writer capabilities remain explicitly fenced. Public write entry points
//! are exported only with the `experimental-write` feature.

#[path = "migration_history.rs"]
mod migration_history;
#[path = "mirror_image_state.rs"]
mod mirror_image_state;
pub(crate) use migration_history::{ImportedRange, MigrationHistoryError};

#[cfg(feature = "experimental-aio")]
use crate::rados_context::RadosAioFns;
use crate::{
    image_api::{context_errno, head_errno, read_errno, snapshot_errno},
    image_owner::{
        HeaderMap, ImageOwner, OwnerAcquireError, OwnerObservation, OwnerParts, OwnerState,
    },
    journal_io::RadosJournalBackend,
    journal_session::{
        DataGrant, JournalLifecycle, JournalSession, OpTicket, SystemClock, UNJOURNALED_GRANT,
        release_owner_sequence,
    },
    rados_context::{
        CompareWriteOutcome, HeadSource, HeaderWatch, RadosContextPair, SparseMutation,
        WatchedHeadError, WatchedHeadObservation, WriteLane, WritePermit, map_decode_errno,
    },
};
use rustyrados::diag;
use rustyrbd::{
    HeadObservation, ImageLayout, JournalEvent, JournalEventKind, JournalWriterConfig,
    LoadedObjectMap, ObjectState, ParentSpec, ReplayTarget, SnapshotInfo, SnapshotNamespace,
};
#[cfg(feature = "lab-diagnostics")]
use std::os::raw::c_void;
use std::{collections::HashSet, ffi::CString, os::raw::c_int, sync::Arc};

#[cfg(feature = "lab-diagnostics")]
static LAB_CRYPTO_RMW_HOOK: std::sync::Mutex<Option<(unsafe extern "C" fn(*mut c_void), usize)>> =
    std::sync::Mutex::new(None);

#[cfg(feature = "lab-diagnostics")]
pub(crate) fn arm_lab_crypto_rmw_hook(callback: unsafe extern "C" fn(*mut c_void), data: usize) {
    *LAB_CRYPTO_RMW_HOOK
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = Some((callback, data));
}

#[cfg(feature = "lab-diagnostics")]
fn run_lab_crypto_rmw_hook() {
    let hook = LAB_CRYPTO_RMW_HOOK
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .take();
    if let Some((callback, data)) = hook {
        unsafe { callback(data as *mut c_void) };
    }
}

#[cfg(feature = "experimental-aio")]
pub(crate) struct WatchedReadAdmission {
    pub(crate) cryptor: Option<Arc<rustyrbd::luks::Cryptor>>,
    pub(crate) layout: Arc<ImageLayout>,
    pub(crate) io: *mut std::ffi::c_void,
    pub(crate) rados: RadosAioFns,
    pub(crate) migration_state: Option<u8>,
    /// The head inherits parent layers (a clone): the read resolves them
    /// through the cached layered view.
    pub(crate) layered: bool,
    /// The writer's `view_epoch` at admission: the key of the cached layered view.
    pub(crate) view_epoch: u64,
    pub(crate) permit: crate::rados_context::WritePermit,
}

/// The published read admission of a writable head. An AIO read reuses it
/// while no writer mutation published a newer one, so the read path does not
/// take the writer mutex that whole serial operations hold for their
/// synchronous RADOS I/O.
#[cfg(feature = "experimental-aio")]
pub(crate) struct ReadAdmissionStore {
    published: arc_swap::ArcSwapOption<ReadAdmission>,
    /// Publication counter. A reader accepts a snapshot only when the
    /// counter it read matches the snapshot's, so a mutation that is
    /// published between the two loads is never mistaken for the current
    /// state.
    version: std::sync::atomic::AtomicU64,
}

#[cfg(feature = "experimental-aio")]
impl std::fmt::Debug for ReadAdmissionStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadAdmissionStore").finish_non_exhaustive()
    }
}

#[cfg(feature = "experimental-aio")]
impl ReadAdmissionStore {
    pub(crate) fn new() -> Self {
        Self {
            published: arc_swap::ArcSwapOption::empty(),
            version: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// The current admission, or `None` while no publication is current.
    pub(crate) fn current(&self) -> Option<Arc<ReadAdmission>> {
        let snapshot = self.published.load_full()?;
        (snapshot.version == self.version.load(std::sync::atomic::Ordering::Acquire))
            .then_some(snapshot)
    }

    /// Withdraw the current publication: the writer knows its head state is
    /// stale, so no admission is current until the next publish. A reader
    /// takes the writer mutex and refreshes instead of reusing it.
    pub(crate) fn withdraw(&self) {
        self.version
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    }

    /// The publication counter: a publish and a withdraw each advance it.
    #[cfg(test)]
    pub(crate) fn version(&self) -> u64 {
        self.version.load(std::sync::atomic::Ordering::Acquire)
    }

    fn publish(&self, mut admission: ReadAdmission) {
        admission.version = self
            .version
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
            + 1;
        self.published.store(Some(Arc::new(admission)));
    }
}

/// One published read admission: the head state an AIO read needs, plus the
/// watch gate that admits the read and detects a peer notification.
#[cfg(feature = "experimental-aio")]
pub(crate) struct ReadAdmission {
    version: u64,
    generation: u64,
    view_epoch: u64,
    layered: bool,
    layout: Arc<ImageLayout>,
    cryptor: Option<Arc<rustyrbd::luks::Cryptor>>,
    io: *mut std::ffi::c_void,
    rados: RadosAioFns,
    migration_state: Option<u8>,
    gate: crate::rados_context::WatchReadGate,
}

// SAFETY: the ioctx and its provider function table belong to the writer that
// owns the image and outlive every read admitted from this snapshot; the
// remaining state is `Send + Sync`.
#[cfg(feature = "experimental-aio")]
unsafe impl Send for ReadAdmission {}
#[cfg(feature = "experimental-aio")]
unsafe impl Sync for ReadAdmission {}

#[cfg(feature = "experimental-aio")]
impl ReadAdmission {
    /// Admit one read under this snapshot. `Err(None)` means a newer watch
    /// generation may make a refresh succeed, so the caller takes the writer
    /// mutex; `Err(Some(errno))` is a refused watch.
    pub(crate) fn admit(&self) -> Result<WatchedReadAdmission, Option<c_int>> {
        match self.gate.admit_io(self.generation) {
            Ok(permit) => Ok(WatchedReadAdmission {
                cryptor: self.cryptor.clone(),
                layout: Arc::clone(&self.layout),
                io: self.io,
                rados: self.rados,
                migration_state: self.migration_state,
                layered: self.layered,
                view_epoch: self.view_epoch,
                permit,
            }),
            Err(crate::rados_context::WatchedHeadError::Stale) => Err(None),
            Err(error) => Err(Some(watched_errno(error))),
        }
    }
}

// prepare_image_update receives one completed managed TRY status, not the
// stage-aware manual/DATA acquisition result. Normalization never grants a
// lease: the caller must still have a prepared local owner.
fn local_try_completion(status: c_int, owned: bool, unlocked: c_int) -> Result<(), c_int> {
    if status < 0 && status != -libc::EAGAIN && status != -libc::EBUSY {
        return Err(status);
    }
    if owned { Ok(()) } else { Err(unlocked) }
}

const FEATURE_LAYERING: u64 = 1;
/// STRIPINGV2 selects the stripe geometry the layout code reads; the writer
/// itself needs no capability for it, so only the admission matrix names it.
#[cfg(test)]
const FEATURE_STRIPINGV2: u64 = 1 << 1;
const FEATURE_OBJECT_MAP: u64 = 8;
const FEATURE_DEEP_FLATTEN: u64 = 32;
const OPERATION_FEATURES_ALL: u64 = 0x0f;

pub(crate) fn operations_disabled(features: Option<u64>) -> bool {
    features.is_some_and(|features| features & !OPERATION_FEATURES_ALL != 0)
}

/// The snapshot wire format of a writable head (WP-5 S6), decided once per
/// snapshot mutation from the writer's head source. It selects the class
/// method names, payloads and the header object of create/remove/rename/limit;
/// the object-rollback and resize steps of a rollback are format-agnostic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SnapshotWire {
    /// `rbd_header.<id>`: namespace payloads and the per-ID snapshot record.
    V2,
    /// `<name>.rbd`: the old-snapshot class calls of cls_rbd.md B.9b.
    Legacy,
}

/// Local name lookup indexes namespace kind, not mutable variant payload.
/// Wire records and durable class operations retain full namespace equality.
fn snapshot_name_namespace_eq(left: &SnapshotNamespace, right: &SnapshotNamespace) -> bool {
    std::mem::discriminant(left) == std::mem::discriminant(right)
}

/// The wire intermediate state can be completed by either transition.
fn protection_change_preflight(current: u8, protect: bool) -> Result<(), c_int> {
    if protect && current == 2 {
        return Err(-libc::EBUSY);
    }
    if !protect && current == 0 {
        return Err(-libc::EINVAL);
    }
    Ok(())
}

const FEATURE_OPERATIONS: u64 = 1 << 8;
const FEATURE_EXCLUSIVE_LOCK: u64 = 4;
const FEATURE_FAST_DIFF: u64 = 16;
const FEATURE_JOURNALING: u64 = 64;
/// DATA_POOL selects the data pool the context binds; the writer itself needs
/// no capability for it, so only the admission matrix names it.
#[cfg(test)]
const FEATURE_DATA_POOL: u64 = 128;
/// Snapshot-mode mirroring's non-primary bit: the image-level read-only
/// feature of an ordinary writable handle
/// (image-removal-lifecycle.md "Public operations on a NON_PRIMARY handle").
const FEATURE_NON_PRIMARY: u64 = 1 << 10;
/// The migration state bit: a header state, not a writer capability
/// (migration-lifecycle.md "Source migration-marker cleanup").
const FEATURE_MIGRATING: u64 = 1 << 9;
/// The pinned known feature bits, `cls_rbd.md` A.4 `FEATURES_ALL` (bits 0-11).
/// It is the class's writable-open mask, so a stored bit outside it is not
/// part of the observed capability word.
const FEATURES_ALL: u64 = (1 << 12) - 1;
const CLONE_CHILD_OP_FEATURE: u64 = 1 << 1;
/// Pinned header flag bits: 1 OBJECT_MAP_INVALID, 2 FAST_DIFF_INVALID.
const FLAG_OBJECT_MAP_INVALID: u64 = 1;
const FLAG_FAST_DIFF_INVALID: u64 = 2;

/// Physical objects with retained partial prefixes in the last stripe set.
fn rebuild_partial_tail(layout: &ImageLayout) -> impl Iterator<Item = (u64, u64)> + '_ {
    let first =
        layout.image_size() / layout.object_size() / layout.stripe_count() * layout.stripe_count();
    (first..layout.object_count()).filter_map(move |number| {
        let end = layout.object_prefix_end(number, layout.image_size());
        (end != 0 && end < layout.object_size()).then_some((number, end))
    })
}

/// Visit only objects intersecting a logical shrink tail. Set/stripe ordering
/// keeps the visited numbers unique without walking earlier image objects.
fn visit_trimmed_objects(
    layout: &ImageLayout,
    logical_end: u64,
    mut visit: impl FnMut(u64, u64) -> Result<(), c_int>,
) -> Result<(), c_int> {
    if logical_end >= layout.image_size() || layout.image_size() == 0 {
        return Ok(());
    }
    let first = layout
        .first_extent(logical_end, layout.image_size() - logical_end)
        .ok_or(-libc::EIO)?;
    let last = layout
        .first_extent(layout.image_size() - 1, 1)
        .ok_or(-libc::EIO)?;
    if layout.stripe_count() == 1 {
        for number in (first.object_number..=last.object_number).rev() {
            let end = layout.object_prefix_end(number, logical_end);
            if end < layout.object_size() {
                visit(number, end)?;
            }
        }
        return Ok(());
    }

    let count = layout.stripe_count();
    let first_set = first.object_number / count;
    let last_set = last.object_number / count;
    let set_bytes = layout
        .object_size()
        .checked_mul(count)
        .ok_or(-libc::EOVERFLOW)?;
    let mut set = last_set;
    loop {
        let base = set.checked_mul(set_bytes).ok_or(-libc::EOVERFLOW)?;
        let segment_start = if set == first_set { logical_end } else { base };
        let segment_end = if set == last_set {
            layout.image_size()
        } else {
            base.checked_add(set_bytes).ok_or(-libc::EOVERFLOW)?
        };
        let first_block = (segment_start - base) / layout.stripe_unit();
        let last_block = (segment_end - 1 - base) / layout.stripe_unit();
        let first_position = first_block % count;
        let last_position = last_block % count;
        let visit_position = |position: u64,
                              visit: &mut dyn FnMut(u64, u64) -> Result<(), c_int>|
         -> Result<(), c_int> {
            let number = set * count + position;
            let end = layout.object_prefix_end(number, logical_end);
            if end < layout.object_size() {
                visit(number, end)?;
            }
            Ok(())
        };
        if last_block - first_block + 1 >= count {
            for position in (0..count).rev() {
                visit_position(position, &mut visit)?;
            }
        } else if first_position <= last_position {
            for position in (first_position..=last_position).rev() {
                visit_position(position, &mut visit)?;
            }
        } else {
            for position in (first_position..count).rev() {
                visit_position(position, &mut visit)?;
            }
            for position in (0..=last_position).rev() {
                visit_position(position, &mut visit)?;
            }
        }
        if set == first_set {
            break;
        }
        set -= 1;
    }
    Ok(())
}

fn encrypted_trim_end(tail: Option<&(ImageLayout, u64)>, number: u64, surviving_end: u64) -> u64 {
    if surviving_end == 0 {
        return 0;
    }
    tail.map_or(surviving_end, |(layout, end)| {
        surviving_end.max(layout.object_prefix_end(number, *end))
    })
}

pub(crate) struct SnapshotMapRemovalIo<'a> {
    pub(crate) watch: &'a HeaderWatch,
    pub(crate) map_access: &'a mut crate::rados_context::PreparedMapAccess,
    pub(crate) header: &'a mut crate::rados_context::HeaderLockLease,
    pub(crate) contexts: &'a mut RadosContextPair,
    pub(crate) image_id: &'a [u8],
    pub(crate) snapshot_id: u64,
}

impl crate::snapshot_remove::ObjectMapRemovalProvider for SnapshotMapRemovalIo<'_> {
    fn merge(&mut self, successor: Option<u64>, bytes: &[u8]) -> i32 {
        self.map_access
            .snapshot_removed(self.watch, self.header, successor, bytes)
    }

    fn invalidate_successor(&mut self, successor: Option<u64>, fast_diff: bool) -> i32 {
        self.map_access
            .invalidate_successor(self.watch, self.header, successor, fast_diff)
    }

    fn delete_removed_map(&mut self) -> i32 {
        self.contexts
            .remove_object_map_snapshot(self.image_id, self.snapshot_id)
    }
}

#[derive(Clone, Copy)]
pub(crate) enum DataRequest {
    Write(usize),
    Sparse { length: u64 },
    Pattern { length: usize, pattern: usize },
    Compare { expected: usize, replacement: usize },
}

impl DataRequest {
    /// The bytes the request mutates, after its shape checks: a zero pattern
    /// or a pattern that does not divide the length, and a compare whose
    /// replacement length differs, are argument errors.
    pub(crate) fn length(self) -> Result<u64, c_int> {
        Ok(match self {
            Self::Write(length) => length as u64,
            Self::Sparse { length } => length,
            Self::Pattern { length, pattern } => {
                if pattern == 0 || !length.is_multiple_of(pattern) {
                    return Err(-libc::EINVAL);
                }
                length as u64
            }
            Self::Compare {
                expected,
                replacement,
            } => {
                if expected != replacement {
                    return Err(-libc::EINVAL);
                }
                expected as u64
            }
        })
    }
}

/// Why a writable open refused an observed head, with the errno stock answers
/// for it.
///
/// The cause, not the errno, selects the one refusal a snapshot-selected
/// public open may serve through its read-only view: only
/// [`Self::MigratingHeader`] is that cause. Every `-EROFS` of another origin
/// (a PREPARING migration destination refused by [`WritePurpose::validate`])
/// stays a plain [`Self::Refused`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenRefusal {
    /// The observed head carries the MIGRATING bit, which an ordinary
    /// writable refresh rejects with `-EROFS` (migration-lifecycle.md
    /// "Concurrent classic client"). A migrating destination that no
    /// migration purpose admits takes this path too.
    MigratingHeader,
    /// JOURNALING without EXCLUSIVE_LOCK: no stock API creates this state, so
    /// the open is refused instead of writing the journal unjournaled.
    JournalingWithoutLock,
    /// Any other refusal of the open path, answered with this errno.
    Refused(c_int),
}

impl OpenRefusal {
    /// The errno the open answers.
    pub(crate) fn errno(self) -> c_int {
        match self {
            Self::MigratingHeader => -libc::EROFS,
            Self::JournalingWithoutLock => -libc::EOPNOTSUPP,
            Self::Refused(status) => status,
        }
    }

    /// Whether a snapshot-selected public open may still serve the head
    /// through the read-only view instead of returning [`Self::errno`]: the
    /// migrating header, and every writer capability this open lacks
    /// (`-EOPNOTSUPP`), which a read-only snapshot view does not need. The
    /// other `-EROFS` causes (a PREPARING destination) keep their errno.
    pub(crate) fn serves_snapshot_read(self) -> bool {
        matches!(self, Self::MigratingHeader) || self.errno() == -libc::EOPNOTSUPP
    }
}

impl From<c_int> for OpenRefusal {
    fn from(status: c_int) -> Self {
        Self::Refused(status)
    }
}

impl std::fmt::Display for OpenRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.errno())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WriterCapabilities {
    exclusive_lock: bool,
    object_map: bool,
    fast_diff: bool,
    /// The image's JOURNALING feature bit; accepted only with EXCLUSIVE_LOCK.
    journaling: bool,
}

impl WriterCapabilities {
    /// Writable-open admission of one observed head feature word.
    ///
    /// Admission is not a supported-set comparison. The class reply carries
    /// the full stored word in `features` and an incompatible mask of
    /// `features & RBD_FEATURES_ALL` (4095); refresh refuses only a *replied*
    /// incompatible bit outside `RBD_FEATURES_ALL`, which that mask cannot
    /// produce, so a stored bit outside bits 0-11 opens and writes
    /// (image-removal-lifecycle.md "Writable feature compatibility and plugin
    /// boundary"; cls_rbd.md A.5 `get_features`; live cell
    /// `writable-feature-mask`). It is not a capability, so it is masked out
    /// of the capability word. The bits inside the mask that need no writer
    /// capability — LAYERING, STRIPINGV2, DEEP_FLATTEN, DATA_POOL, OPERATIONS,
    /// NON_PRIMARY, DIRTY_CACHE — are admitted as the independent capability
    /// flags of the code that owns them; the {EXCLUSIVE_LOCK, OBJECT_MAP,
    /// FAST_DIFF} dependencies are create/update rules, not open rules
    /// (writer-feature-admission.md "Independent ordinary writer features",
    /// "Writable open feature mask").
    ///
    /// Two bits are not capabilities:
    ///
    /// - MIGRATING is a header state. Stock's ordinary writable refresh
    ///   rejects a migrating header with `-EROFS` (migration-lifecycle.md
    ///   "Source migration-marker cleanup", "Concurrent classic client"), so
    ///   own refuses it with the same `-EROFS` and reports the cause as
    ///   [`OpenRefusal::MigratingHeader`]: the snapshot-selected read-only
    ///   fallback of the public open keys on that cause, never on the errno
    ///   (writer-feature-admission.md "Writable open feature mask").
    /// - JOURNALING without EXCLUSIVE_LOCK never occurs in a stock-created
    ///   image (create and `rbd_update_features` both require the lock). The
    ///   journal is active only under an owned lock (ffi-journal-io.md "Active
    ///   writer and ownership"), so this state is refused instead of writing
    ///   unjournaled.
    fn from_features(features: u64) -> Result<Self, OpenRefusal> {
        let features = features & FEATURES_ALL;
        if features & FEATURE_MIGRATING != 0 {
            return Err(OpenRefusal::MigratingHeader);
        }
        let exclusive_lock = features & FEATURE_EXCLUSIVE_LOCK != 0;
        let journaling = features & FEATURE_JOURNALING != 0;
        if journaling && !exclusive_lock {
            return Err(OpenRefusal::JournalingWithoutLock);
        }
        Ok(Self {
            exclusive_lock,
            object_map: features & FEATURE_OBJECT_MAP != 0,
            fast_diff: features & FEATURE_FAST_DIFF != 0,
            journaling,
        })
    }
}

/// The one read-only derivation and effective capability set of an observed
/// head.
///
/// The NON_PRIMARY feature makes an ordinary writable handle read-only
/// (image-removal-lifecycle.md "Public operations on a NON_PRIMARY
/// handle"): the handle admits the open, but creates no
/// exclusive-lock and no HEAD object-map state, so the effective capability
/// clears the lock. Dedicated internal writers strip the bit through
/// [`WritePurpose::metadata_features`] and are never read-only. A mirror role
/// transition clears the bit of the handle's mask for its duration
/// (ffi-mirror-image-promote.md "Handle state of promote/demote",
/// [`FlatImageWriter::begin_mirror_transition`]).
fn writer_state(
    purpose: WritePurpose,
    features: u64,
    read_only_mask_cleared: bool,
) -> Result<(WriterCapabilities, bool), OpenRefusal> {
    let mut capabilities =
        WriterCapabilities::from_features(features & !purpose.metadata_features())?;
    let read_only = purpose == WritePurpose::Image
        && !read_only_mask_cleared
        && features & FEATURE_NON_PRIMARY != 0;
    if read_only {
        // A read-only context owns no lock and no map: the DATA gate, the
        // forwarding route and the pipelined path all see no lock capability.
        capabilities.exclusive_lock = false;
    }
    Ok((capabilities, read_only))
}

/// The ownership reconfiguration a committed object-map transition requires
/// on this handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FeatureRefreshAction {
    /// Load the version's map under the map lease on a retained owner.
    LoadMap,
    /// Drop the retained map lease, keeping header ownership.
    DropMap,
}

/// Select the reconfiguration for an object-map feature transition given
/// the retained ownership and the new feature state. Open-writer feature
/// transitions are reconfigurations, not refusals: the exclusive-lock toggle
/// follows through the writer's lock-state reconfiguration, and
/// object-map/fast-diff changes load or drop the retained map state during
/// the same refresh. A migrating header stays refused by
/// [`WriterCapabilities::from_features`] with `-EROFS`
/// ([`OpenRefusal::MigratingHeader`]), as stock refuses it.
/// A non-owner handle retains nothing and loads nothing; the next write
/// acquires lock and map as usual.
pub(crate) fn feature_refresh_action(
    owned_header: bool,
    owned_map: bool,
    map_present: bool,
) -> Option<FeatureRefreshAction> {
    if map_present {
        (owned_header && !owned_map).then_some(FeatureRefreshAction::LoadMap)
    } else {
        owned_map.then_some(FeatureRefreshAction::DropMap)
    }
}

/// Journaling-image DATA admission inside the single `journaling` branch.
///
/// Replay re-executes DATA unjournaled; a closed session on a journaling
/// image is refused (`-EROFS`), never written unjournaled.
fn journal_admission(session_open: bool, replay: bool) -> Result<bool, c_int> {
    if replay {
        return Ok(false);
    }
    if session_open {
        Ok(true)
    } else {
        Err(-libc::EROFS)
    }
}

/// Take one `u32` length-prefixed byte string of the metadata class input.
fn take_metadata_field<'a>(input: &'a [u8], at: &mut usize) -> Result<&'a [u8], c_int> {
    let end = at.checked_add(4).ok_or(-libc::EINVAL)?;
    let length = input.get(*at..end).ok_or(-libc::EINVAL)?;
    let length = u32::from_le_bytes(length.try_into().map_err(|_| -libc::EINVAL)?) as usize;
    *at = end;
    let end = at.checked_add(length).ok_or(-libc::EINVAL)?;
    let bytes = input.get(*at..end).ok_or(-libc::EINVAL)?;
    *at = end;
    Ok(bytes)
}

/// Decode the `metadata_set`/`metadata_remove` class input into the journal
/// event's key and optional value.
fn metadata_event_parts<'a>(
    method: &std::ffi::CStr,
    input: &'a [u8],
) -> Result<(&'a [u8], Option<&'a [u8]>), c_int> {
    let mut at = 0usize;
    if method == c"metadata_set" {
        // A leading raw u32 is the update flag; the key and value follow.
        at = at.checked_add(4).ok_or(-libc::EINVAL)?;
        let key = take_metadata_field(input, &mut at)?;
        let value = take_metadata_field(input, &mut at)?;
        Ok((key, Some(value)))
    } else if method == c"metadata_remove" {
        let key = take_metadata_field(input, &mut at)?;
        Ok((key, None))
    } else {
        Err(-libc::EINVAL)
    }
}

/// Encode a metadata class input from a journal event's key and value.
fn metadata_input(key: &[u8], value: Option<&[u8]>) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(value) = value {
        out.extend_from_slice(&1u32.to_le_bytes());
        push_metadata_field(&mut out, key);
        push_metadata_field(&mut out, value);
    } else {
        push_metadata_field(&mut out, key);
    }
    out
}

/// Append one `u32` length-prefixed byte string to a metadata class input.
fn push_metadata_field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

/// Request table, owner transport, request timeout and image ID used to
/// forward one administrative request to the lock owner.
pub(crate) type AdminForwardingResources = (
    Arc<rustyrbd::AdminRequests>,
    crate::rados_context::AdminOperationTransport,
    std::time::Duration,
    Vec<u8>,
);

/// The pinned `librbd_progress_fn_t`: `(offset, total, arg)`.

#[derive(Clone, Copy, PartialEq, Eq)]
enum MapGeometry {
    Current,
    Rebuild,
}

#[derive(Clone, Copy)]
enum MapResize {
    Data,
    Rebuild,
}

/// Outcome of one attempt to publish a snapshot header record.
enum SnapshotPublish {
    /// The header accepted the record and the object map follows.
    Published(CommittedUpdate, u64),
    /// The header holds a newer snapshot id. The attempt must be repeated
    /// with a freshly allocated id.
    Stale,
    /// The attempt failed with this status.
    Failed(c_int),
}

/// Public writes remain fenced on migrating headers. Only the migration
/// executor may initialize a verified EXECUTING destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WritePurpose {
    Image,
    NativeImport,
    MigrationDestination,
    /// The source of a paired migration abort (B5): the header carries the SRC
    /// record in ABORTING and the revert writes the destination delta into the
    /// source HEAD under the source's own snapshot context.
    MigrationSource,
    ParentSnapshotCleanup,
    MirrorSnapshotMetadata,
}

impl WritePurpose {
    fn metadata_features(self) -> u64 {
        FEATURE_OPERATIONS
            | match self {
                // A NON_PRIMARY image is a metadata state, not a capability:
                // an ordinary writable handle admits it and derives its
                // read-only state instead of refusing the open.
                Self::Image => FEATURE_NON_PRIMARY,
                Self::NativeImport => 1 << 9,
                Self::MigrationDestination => 1 << 9,
                Self::MigrationSource => 1 << 9,
                Self::ParentSnapshotCleanup => (1 << 6) | (1 << 10),
                Self::MirrorSnapshotMetadata => 1 << 10,
            }
    }

    fn validate(
        self,
        contexts: &mut RadosContextPair,
        image: &rustyrbd::migration_terminal::ImageRef,
        head: &HeadObservation,
    ) -> Result<Option<u8>, c_int> {
        if matches!(
            self,
            Self::Image | Self::ParentSnapshotCleanup | Self::MirrorSnapshotMetadata
        ) {
            return Ok(None);
        }
        use crate::image_api::migration::{
            MIGRATION_HEADER_TYPE_DST, MIGRATION_HEADER_TYPE_SRC, MIGRATION_STATE_ABORTING,
            MIGRATION_STATE_EXECUTING, dec_migration_spec,
        };
        if image.is_v1() {
            // A format-1 header carries no feature mask and no MIGRATING bit:
            // the 34-byte marker selects the record on `<name>.rbd` (spec
            // "Migration marker"). Only the abort revert writes a migrating
            // source, and only after B4 latched ABORTING; a format-1
            // destination does not exist.
            if self != Self::MigrationSource {
                return Err(-libc::EINVAL);
            }
            return match crate::migration_api::read_migration_spec(contexts, image)? {
                Some(spec)
                    if spec.header_type == MIGRATION_HEADER_TYPE_SRC
                        && spec.state == MIGRATION_STATE_ABORTING =>
                {
                    Ok(None)
                }
                Some(_) => Err(-libc::EROFS),
                // The legacy head observation already refuses a marker without
                // a record (D2); a record-less header is not migrating.
                None => Err(-libc::EROFS),
            };
        }
        let image_id = image.id.as_slice();
        if head.header().features & (1 << 9) == 0 {
            return Err(-libc::EINVAL);
        }
        let reply = contexts
            .read_header_class(image_id, c"migration_get", &[])
            .map_err(read_errno)?;
        let spec = dec_migration_spec(&reply)?;
        if self == Self::MigrationSource {
            // Only the abort revert writes a migrating source, and only after
            // B4 latched ABORTING; the revert never loads a migration fallback.
            if spec.header_type != MIGRATION_HEADER_TYPE_SRC
                || spec.state != MIGRATION_STATE_ABORTING
            {
                return Err(-libc::EROFS);
            }
            return Ok(None);
        }
        if spec.header_type != MIGRATION_HEADER_TYPE_DST {
            return Err(-libc::EINVAL);
        }
        if self == Self::MigrationDestination {
            if spec.state != MIGRATION_STATE_EXECUTING {
                return Err(-libc::EROFS);
            }
            return Ok(Some(spec.state));
        }
        let state = crate::migration_api::native_import_destination_state(contexts, image_id)?
            .filter(|state| {
                matches!(
                    *state,
                    crate::image_api::migration::MIGRATION_STATE_PREPARED
                        | crate::image_api::migration::MIGRATION_STATE_EXECUTING
                        | crate::image_api::migration::MIGRATION_STATE_EXECUTED
                )
            })
            .ok_or(-libc::EROFS)?;
        Ok(Some(state))
    }
}

#[cfg(feature = "lab-diagnostics")]
static LAB_OPEN_WATCH_LOSS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(feature = "lab-diagnostics")]
pub(crate) fn arm_lab_open_watch_loss() {
    LAB_OPEN_WATCH_LOSS.store(true, std::sync::atomic::Ordering::Release);
}

#[cfg(feature = "lab-diagnostics")]
pub(crate) fn lab_open_watch_loss_remaining() -> bool {
    LAB_OPEN_WATCH_LOSS.load(std::sync::atomic::Ordering::Acquire)
}

/// One serial writer with a private watched header and data ioctx.
/// The caller must serialize access to this owner; independent owners need
/// the exclusive-lock and copy-up policy before they may write concurrently.
/// A parented clone head is accepted: the parent reference is retained for
/// copyup, preserving inherited bytes before a child mutation.
#[derive(Debug)]
pub struct FlatImageWriter {
    contexts: RadosContextPair,
    purpose: WritePurpose,
    // Every lease releases before the watch drains its announcements.
    ownership: ImageOwner,
    watch: HeaderWatch,
    lane: WriteLane,
    observed: WatchedHeadObservation,
    migration_state: Option<u8>,
    metadata_view: Option<(u64, crate::rados_context::ImageHeadObservation, ImageLayout)>,
    refresh_required: bool,
    map_refresh_required: bool,
    layout: Arc<ImageLayout>,
    /// A running shrink exposes its target through this handle before the
    /// persisted header changes. DATA trimming retains the original layout.
    shrinking_layout: Option<Arc<ImageLayout>>,
    data_pool: i64,
    capabilities: WriterCapabilities,
    /// The one image-level read-only state (NON_PRIMARY), recomputed on every
    /// refresh. A mirror role transition clears it for its duration.
    read_only: bool,
    /// The NON_PRIMARY bit of this handle's read-only mask is cleared while a
    /// mirror promote/demote runs (ffi-mirror-image-promote.md "Handle state
    /// of promote/demote").
    read_only_mask_cleared: bool,
    /// Effective discard granularity for this image's current config view.
    discard_granularity: u64,
    /// Effective `rbd_discard_on_zeroed_write_same` (documented default true):
    /// an all-zero write-same pattern becomes a sparse zero write.
    discard_on_zeroed_write_same: bool,
    /// The effective image config must be refreshed after a committed conf_
    /// metadata update or a watched HeaderUpdate.
    config_refresh_required: bool,
    /// Direct parent of a clone head, or none for an unparented head.
    parent_spec: Option<ParentSpec>,
    /// Installed client-side LUKS cryptor, or none for an unencrypted head.
    /// When present, data I/O is shifted by the LUKS data offset and
    /// AES-XTS transformed; header I/O uses the raw (unshifted) paths.
    cryptor: Option<Arc<rustyrbd::luks::Cryptor>>,
    /// Cryptors for the observed parent snapshots, in chain order.
    parent_cryptors: Vec<Option<Arc<rustyrbd::luks::Cryptor>>>,
    /// Published read admission of this head: an AIO read reuses it while no
    /// writer mutation published a newer one (no writer mutex on that path).
    #[cfg(feature = "experimental-aio")]
    read_admission: Arc<ReadAdmissionStore>,
    renamed_image_name: Option<Vec<u8>>,
    /// The owner generation's journal session (JOURNALING); absent for every
    /// other image and while no owner is held.
    journal: JournalLifecycle<RadosJournalBackend, SystemClock>,
    /// Replay is re-executing the journal; it must never append events.
    journal_replay: bool,
    /// Open-on-acquire policy; see [`JournalAcquirePolicy`].
    journal_policy: JournalAcquirePolicy,
    /// The in-progress journaled operation, retained across writer-mutex
    /// releases (flatten, resize trim, remove).
    journal_op: Option<OpTicket>,
    /// Invalidation epoch of every cache derived from this writer's
    /// installed metadata (the handle's layered read view, RBDIO-1). It
    /// advances in [`Self::invalidate_views`], which runs on every edge that
    /// can change what a clone reads through its parent chain:
    /// - every installed head observation (`refresh_observed_inner`), i.e. a
    ///   delivered header notification or a lost/replaced watch (peer resize,
    ///   flatten, parent detach, snapshot create/remove/rollback, feature or
    ///   migration change) and every local metadata operation, which
    ///   re-observes the head before it returns;
    /// - an installed or cleared child cryptor and installed parent cryptors
    ///   (encryption load/format);
    /// - every exclusive-lock release: a peer may change the image while it
    ///   owns the lock, and its notification is the next refresh.
    ///
    /// A cache entry is valid only while its recorded epoch equals this
    /// value, read under the writer mutex.
    view_epoch: u64,
    /// The observed parent chain of the current head (RBDIO-2), shared by
    /// every copy-up, flatten and synchronous read of this epoch. Parent
    /// layers read immutable parent snapshots, so only the relationship
    /// (parent spec, overlap, cryptors) can go stale, and every edge that
    /// changes it runs [`Self::invalidate_views`], which drops this cache.
    parent_layers: Option<Arc<[crate::image_api::ParentLayer]>>,
    /// `(id, image size)` of every snapshot in the current SnapContext, in
    /// SnapContext order (RBDIO-6): copy-up publishes per-snapshot map
    /// entries from it without a header read per snapshot. Snapshot sizes
    /// are immutable; the ID set changes only with an installed head, which
    /// drops this cache in [`Self::invalidate_views`].
    snapshot_sizes: Option<Arc<[(u64, u64)]>>,
    #[cfg(feature = "lab-diagnostics")]
    lab_validation_loss: u8,
}

// Provider handles belong to this serial owner. Moving it between caller or
// recovery threads is safe; shared access always goes through its Mutex.
unsafe impl Send for FlatImageWriter {}

/// Variant R of WP-9 OPEN-1: an encrypted handle may never append DATA events.
/// The journal stores caller plaintext, a replay without the key would write it
/// over ciphertext, and every stock-admitted state (enable after load, peer
/// enable followed by refresh) ends in an unencrypted replay. The refusal is a
/// capability check, so a refresh that follows a peer's JOURNALING enable
/// refuses the next DATA write without any journal append.
fn encrypted_journal_data_refused(cryptor_loaded: bool, journaling: bool) -> bool {
    cryptor_loaded && journaling
}

/// A revision scan owns its immutable layout, DATA ioctx and write admission.
/// It has no borrow of the writer, so progress callbacks may query the image.
pub(crate) struct ObjectMapRebuildScan {
    contexts: RadosContextPair,
    layout: Arc<ImageLayout>,
    plan: rustyrbd::ObjectMapRebuild,
    map: LoadedObjectMap,
    permit: WritePermit,
    generation: u64,
    managed: Arc<crate::rados_context::ManagedOwner>,
    expected_owner: u64,
}
impl ObjectMapRebuildScan {
    pub(crate) fn check(&self) -> Result<(), crate::rados_context::WritePermitError> {
        if self.managed.epoch() != self.expected_owner || self.managed.admin_admission() != Ok(true)
        {
            return Err(crate::rados_context::WritePermitError::OwnershipRestart);
        }
        self.permit.check_generation(self.generation)
    }
    pub(crate) fn run(
        &mut self,
        mut validate: impl FnMut() -> Result<(), crate::rados_context::WritePermitError>,
        progress: impl FnMut(u64, u64) -> c_int,
    ) -> Result<(), crate::rados_context::WritePermitError> {
        self.check()?;
        validate()?;
        scan_object_map_owned(
            &self.contexts,
            &self.layout,
            &self.plan,
            &mut self.map,
            &ScanAuthority {
                permit: &self.permit,
                generation: self.generation,
                managed: &self.managed,
                expected_owner: self.expected_owner,
            },
            validate,
            progress,
        )
    }
}

/// Retained owner and write-generation authority of one object-map scan.
struct ScanAuthority<'a> {
    permit: &'a WritePermit,
    generation: u64,
    managed: &'a Arc<crate::rados_context::ManagedOwner>,
    expected_owner: u64,
}

/// Walk one object-map scan, revalidating the retained owner and write
/// generation around every revision query and progress callback.
fn scan_object_map_owned(
    contexts: &RadosContextPair,
    layout: &Arc<ImageLayout>,
    plan: &rustyrbd::ObjectMapRebuild,
    map: &mut LoadedObjectMap,
    authority: &ScanAuthority<'_>,
    mut validate: impl FnMut() -> Result<(), crate::rados_context::WritePermitError>,
    progress: impl FnMut(u64, u64) -> c_int,
) -> Result<(), crate::rados_context::WritePermitError> {
    use crate::rados_context::WritePermitError;
    contexts.scan_object_map(
        layout,
        plan,
        map,
        || {
            authority.permit.check_generation(authority.generation)?;
            if authority.managed.epoch() != authority.expected_owner
                || authority.managed.admin_admission() != Ok(true)
            {
                return Err(WritePermitError::OwnershipRestart);
            }
            validate()
        },
        progress,
    )
}

/// A read-only object-map consistency scan (spec section 11,
/// `check_object_map`). It owns the same immutable scan resources as
/// [`ObjectMapRebuildScan`] but keeps both the stored map (the claim) and the
/// states the walk confirmed from the objects themselves.
#[cfg(feature = "librbd-cxx")]
pub(crate) struct ObjectMapCheckScan {
    contexts: RadosContextPair,
    layout: Arc<ImageLayout>,
    plan: rustyrbd::ObjectMapRebuild,
    claimed: LoadedObjectMap,
    actual: LoadedObjectMap,
    permit: WritePermit,
    generation: u64,
    managed: Arc<crate::rados_context::ManagedOwner>,
    expected_owner: u64,
}

#[cfg(feature = "librbd-cxx")]
impl ObjectMapCheckScan {
    pub(crate) fn check(&self) -> Result<(), crate::rados_context::WritePermitError> {
        if self.managed.epoch() != self.expected_owner || self.managed.admin_admission() != Ok(true)
        {
            return Err(crate::rados_context::WritePermitError::OwnershipRestart);
        }
        self.permit.check_generation(self.generation)
    }

    /// Walk every object and report whether the stored map contradicts the
    /// objects' actual existence. A map entry of exists/exists-clean for an
    /// absent or pending object is benign and not a mismatch (spec section 11
    /// step 3); the converse is.
    pub(crate) fn run(
        &mut self,
        mut validate: impl FnMut() -> Result<(), crate::rados_context::WritePermitError>,
        progress: impl FnMut(u64, u64) -> c_int,
    ) -> Result<bool, crate::rados_context::WritePermitError> {
        self.check()?;
        validate()?;
        scan_object_map_owned(
            &self.contexts,
            &self.layout,
            &self.plan,
            &mut self.actual,
            &ScanAuthority {
                permit: &self.permit,
                generation: self.generation,
                managed: &self.managed,
                expected_owner: self.expected_owner,
            },
            validate,
            progress,
        )?;
        Ok((0..self.layout.object_count()).any(|number| {
            matches!(
                (self.claimed.state(number), self.actual.state(number)),
                (
                    Some(ObjectState::Nonexistent | ObjectState::Pending),
                    Some(ObjectState::Exists | ObjectState::ExistsClean)
                )
            )
        }))
    }
}

/// Retained authority and geometry through resize DATA and header stages.
pub(crate) struct ResizePlan {
    accepted_owner: Option<u64>,
    size: u64,
    old_layout: Arc<ImageLayout>,
    permit: WritePermit,
    generation: u64,
    owner_epoch: Option<u64>,
}

impl ResizePlan {
    pub(crate) fn old_raw_size(&self) -> u64 {
        self.old_layout.image_size()
    }

    pub(crate) fn new_raw_size(&self) -> u64 {
        self.size
    }
}

/// A durable mutation awaiting publication outside the writer mutex.
/// Refresh failure does not undo commitment or suppress the final notification.
pub(crate) struct CommittedUpdate {
    mutation_status: c_int,
    refresh_status: c_int,
}
impl CommittedUpdate {
    /// Internal silent stages install their view without publishing an event.
    pub(crate) fn view_result(&self) -> Result<(), c_int> {
        if self.refresh_status == 0 {
            Ok(())
        } else {
            Err(self.refresh_status)
        }
    }

    pub(crate) fn finish(self, notify: impl FnOnce() -> c_int) -> c_int {
        // A failed request suppresses its outer C_NotifyUpdate even when an
        // intermediate header mutation committed. Evaluate publication lazily.
        if self.mutation_status != 0 {
            return self.mutation_status;
        }
        let notification_status = notify();
        if notification_status == 0 {
            self.refresh_status
        } else {
            notification_status
        }
    }

    /// Apply post-notify configuration refresh only after successful
    /// publication. The metadata mutation is already committed if this fails.
    pub(crate) fn finish_after_notify(
        self,
        notify: impl FnOnce() -> c_int,
        refresh: impl FnOnce() -> Result<(), c_int>,
    ) -> c_int {
        if self.mutation_status != 0 {
            return self.mutation_status;
        }
        let notification_status = notify();
        if notification_status != 0 {
            return notification_status;
        }
        match refresh() {
            Ok(()) => self.refresh_status,
            Err(status) => status,
        }
    }
}

/// Documented default of `rbd_discard_granularity_bytes`.
const DEFAULT_DISCARD_GRANULARITY: u64 = 64 * 1024;

/// Smallest sparse chunk accepted by the pinned sparsify API.
const MIN_SPARSE_SIZE: u64 = 4096;

/// Plaintext of the crypto units covering an encrypted compare-and-write,
/// from one versioned object read (`returned`: `None` = absent object, else
/// the returned byte count). Absent objects and bytes past a short reply are
/// logical zeroes; only returned ciphertext is decrypted, with the same
/// whole-unit rule as the encrypted read path.
#[cfg(any(
    test,
    not(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))
))]
fn encrypted_unit_plaintext(
    cryptor: &rustyrbd::luks::Cryptor,
    buffer: &mut [u8],
    returned: Option<usize>,
    logical_start: u64,
) -> Result<(), c_int> {
    let returned = returned.unwrap_or(0);
    if returned > buffer.len() || !returned.is_multiple_of(16) {
        return Err(-libc::EIO);
    }
    let extent = (0, returned);
    let extents = if returned == 0 {
        &[][..]
    } else {
        std::slice::from_ref(&extent)
    };
    cryptor
        .decrypt_sparse_fragment(buffer, logical_start, extents)
        .map_err(|_| -libc::EIO)
}

/// Whether an encrypted compare-and-write read of an absent object should
/// copy up the parent range first. One attempt per observation: a parent
/// range holding no data copies up nothing, and repeating would never end.
fn copyup_wanted(absent: bool, inherits: bool, already_tried: bool) -> bool {
    absent && inherits && !already_tried
}

/// Index of the first differing byte within the compare window. Encrypted
/// compare-and-write publishes this index without a data-object base.
fn first_mismatch(stored: &[u8], expected: &[u8]) -> Option<usize> {
    stored
        .iter()
        .zip(expected)
        .position(|(stored, expected)| stored != expected)
}

/// Stock encrypts below striping, on object extents, and refuses (`-EINVAL`)
/// a request whose object extents do not start on a crypto-unit boundary of
/// the image. With `stripe_count > 1` that happens exactly when the stripe
/// unit is not a multiple of the crypto unit (live control: stock logs
/// `image offset: N not aligned to block size: 4096`).
fn encrypted_stripe_refused(layout: &ImageLayout, sector: u64) -> Result<(), c_int> {
    if layout.stripe_count() > 1 && !layout.stripe_unit().is_multiple_of(sector) {
        return Err(-libc::EINVAL);
    }
    Ok(())
}

/// Whether one encrypted range can be submitted as staged whole units: the
/// offset and the whole length are data units, the unit divides the object
/// amplitude of a striped layout, and the range stays inside the payload.
fn encrypted_chunk_pipelineable(
    layout: &ImageLayout,
    cryptor: &rustyrbd::luks::Cryptor,
    offset: u64,
    length: u64,
) -> bool {
    let unit = cryptor.sector_size() as u64;
    let logical_size = layout.image_size().saturating_sub(cryptor.data_offset());
    offset.is_multiple_of(unit)
        && length.is_multiple_of(unit)
        && offset
            .checked_add(length)
            .is_some_and(|end| end <= logical_size)
        && encrypted_stripe_refused(layout, unit).is_ok()
}

/// Length of one generated encrypted chunk starting at logical `at`: the
/// raw extent remaining in its object, rounded up to whole crypto units and
/// clipped to the request `end`.
fn encrypted_chunk_len(at: u64, extent: u64, end: u64, sector: u64) -> Result<usize, c_int> {
    let chunk_end = at
        .checked_add(extent)
        .and_then(|extent_end| extent_end.checked_next_multiple_of(sector))
        .ok_or(-libc::EOVERFLOW)?
        .min(end);
    usize::try_from(chunk_end - at).map_err(|_| -libc::EOVERFLOW)
}

/// Fill `chunk` with `pattern` repeated from pattern position `phase`.
fn fill_pattern(chunk: &mut [u8], pattern: &[u8], mut phase: usize) {
    let mut at = 0;
    while at < chunk.len() {
        let count = (pattern.len() - phase).min(chunk.len() - at);
        chunk[at..at + count].copy_from_slice(&pattern[phase..phase + count]);
        at += count;
        phase = 0;
    }
}

/// Trailing whole sparse chunks can be removed after their zero comparison.
fn sparsify_tail_start(data: &[u8], sparse_size: usize) -> Option<usize> {
    let used = data
        .iter()
        .rposition(|byte| *byte != 0)
        .map_or(0, |at| at + 1);
    let end = used.div_ceil(sparse_size) * sparse_size;
    (end < data.len() || data.is_empty()).then_some(end)
}

/// Read the effective discard granularity of an image from the cluster
/// configuration.
///
/// The pinned reference uses the configured granularity only when partial
/// discards are skipped; otherwise every partial range is discarded. It
/// also drops the granularity for an image with a dirty cache. The
/// supported feature sets carry no dirty cache, so that rule cannot apply
/// here.
fn discard_granularity(contexts: &RadosContextPair, image_id: &[u8]) -> Result<u64, c_int> {
    let granularity = match contexts.effective_rbd_uint(image_id, c"rbd_discard_granularity_bytes")
    {
        Ok(value) => value,
        // Keep the documented default when the local client has no value.
        Err(status) if status == -libc::ENOENT => DEFAULT_DISCARD_GRANULARITY,
        Err(status) => return Err(status),
    };
    let skip_partial = match contexts.effective_rbd_string(image_id, c"rbd_skip_partial_discard") {
        Ok(value) => crate::image_api::parse_config_bool(value.as_bytes())?,
        // Missing local configuration keeps the documented default.
        Err(status) if status == -libc::ENOENT => true,
        Err(status) => return Err(status),
    };
    Ok(if skip_partial { granularity } else { 0 })
}

fn refresh_cached_config<T>(
    current: &mut T,
    load: impl FnOnce() -> Result<T, c_int>,
) -> Result<(), c_int> {
    let updated = load()?;
    *current = updated;
    Ok(())
}

/// Read the effective `rbd_discard_on_zeroed_write_same` of an image. The
/// pinned reference defaults it to true; a client configuration that does not
/// expose the key (a provider without that option, or the unit-test provider)
/// keeps the documented default.
fn discard_on_zeroed_write_same(
    contexts: &RadosContextPair,
    image_id: &[u8],
) -> Result<bool, c_int> {
    match contexts.effective_rbd_bool(image_id, c"rbd_discard_on_zeroed_write_same") {
        Ok(value) => Ok(value),
        Err(status) if status == -libc::ENOENT || status == -libc::ENOSYS => Ok(true),
        Err(status) => Err(status),
    }
}

/// Align one object-local discard range to the discard granularity.
///
/// The pinned reference rounds the start up and the end down to the
/// granularity and drops an empty range. A range that reaches the end of an
/// object is kept unaligned when the granularity is not smaller than the
/// object, because a tail truncation frees space at any size.
///
/// Returns the aligned range, or `None` when the range must be skipped.
fn align_discard(
    offset: u64,
    length: u64,
    object_size: u64,
    granularity: u64,
) -> Option<(u64, u64)> {
    if granularity == 0 {
        return Some((offset, length));
    }
    let end = offset.checked_add(length)?;
    let step = granularity.min(object_size);
    if step >= object_size && end >= object_size {
        return Some((offset, length));
    }
    let aligned_offset = offset.div_ceil(step).checked_mul(step)?;
    let aligned_end = end - end % step;
    if aligned_offset >= aligned_end {
        return None;
    }
    Some((aligned_offset, aligned_end - aligned_offset))
}

/// Coalesce the logical request's physical coverage before classifying sparse
/// mutations. A full striped object can span many nonadjacent logical stripes;
/// classifying individual stripes would zero then truncate instead of removing.
fn plan_sparse_mutations(
    layout: &ImageLayout,
    offset: u64,
    length: u64,
    thick: Option<bool>,
    granularity: u64,
) -> Result<Vec<(u64, u64, u64, SparseMutation)>, c_int> {
    let end = offset.checked_add(length).ok_or(-libc::EOVERFLOW)?;
    let clipped = layout.clone().with_image_size(end.min(layout.image_size()));
    let object_size = layout.object_size();
    let mut plan = Vec::new();
    // The existing shrink visitor enumerates exactly the physical objects in
    // [offset, clipped EOF), once each, including partial striped sets.
    visit_trimmed_objects(&clipped, offset, |number, begin| {
        let end = clipped.object_prefix_end(number, clipped.image_size());
        let Some((begin, length)) = align_discard(begin, end - begin, object_size, granularity)
        else {
            return Ok(());
        };
        let action = match thick {
            Some(true) => SparseMutation::ThickZero,
            _ if begin == 0 && length == object_size => SparseMutation::Remove,
            _ if begin + length == object_size => SparseMutation::Truncate,
            _ => SparseMutation::Zero,
        };
        plan.try_reserve(1).map_err(|_| -libc::ENOMEM)?;
        plan.push((number, begin, length, action));
        Ok(())
    })?;
    Ok(plan)
}

fn watched_errno(error: WatchedHeadError) -> c_int {
    match error {
        WatchedHeadError::Watch(status) => status,
        WatchedHeadError::Stale => -libc::EAGAIN,
        WatchedHeadError::MismatchedContext => -libc::EINVAL,
        WatchedHeadError::Observe(error) => head_errno(error),
        WatchedHeadError::Legacy(error) => crate::image_api::legacy_errno(error),
    }
}

fn rebuild_scan_errno(error: crate::rados_context::WritePermitError) -> c_int {
    match error {
        crate::rados_context::WritePermitError::Status(status) => status,
        crate::rados_context::WritePermitError::OwnershipRestart => -crate::ERESTART,
    }
}

fn validate_sparse_size(sparse_size: u64, object_size: u64) -> c_int {
    if sparse_size < MIN_SPARSE_SIZE || !sparse_size.is_power_of_two() || sparse_size > object_size
    {
        -libc::EINVAL
    } else {
        0
    }
}

/// Name of data object `number` as a C string held in `name`: the buffer is
/// reused across the extents of one write, so an extent costs no allocation.
fn object_cstr<'a>(
    layout: &ImageLayout,
    number: u64,
    name: &'a mut Vec<u8>,
) -> Result<&'a std::ffi::CStr, c_int> {
    layout.write_object_name(number, name);
    name.push(0);
    std::ffi::CStr::from_bytes_with_nul(name).map_err(|_| -libc::EIO)
}

/// The image reference of a writer's watched header: a legacy head source
/// addresses `<name>.rbd` by name (a format-1 image has no ID), every other
/// head by its ID.
fn head_image_ref(
    image_id: &[u8],
    source: Option<HeadSource>,
) -> rustyrbd::migration_terminal::ImageRef {
    use rustyrbd::migration_terminal::{ImageFormat, ImageRef};
    if source == Some(HeadSource::Legacy) {
        ImageRef {
            format: ImageFormat::V1,
            name: image_id.to_vec(),
            ..ImageRef::default()
        }
    } else {
        ImageRef::by_id(image_id)
    }
}

/// Validate one watched head for the writer. Clone heads are accepted: the
/// parent reference is retained for flatten, and the non-flatten write
/// operations preserve inherited bytes through guarded copyup.
///
/// An unknown header flag stays `-EOPNOTSUPP` ([`OpenRefusal::Refused`]): a
/// capability this writer does not implement, so a snapshot-selected open
/// still serves the read-only view.
fn head_layout(head: &HeadObservation, purpose: WritePurpose) -> Result<ImageLayout, OpenRefusal> {
    WriterCapabilities::from_features(head.header().features & !purpose.metadata_features())?;
    // Operation features are retained for operation-specific guards. Unknown
    // bits disable affected administrative work, not ordinary DATA I/O.
    if head.flags() & !3 != 0 {
        return Err(OpenRefusal::Refused(-libc::EOPNOTSUPP));
    }
    let layout = ImageLayout::from_header_with_stripe(head.header(), head.stripe())
        .map_err(|_| OpenRefusal::Refused(-libc::EIO))?;
    Ok(layout)
}

/// Authority and scan geometry retained across per-object mutex releases.
struct SparsifyPlan {
    sparse_size: u64,
    object_count: u64,
    generation: u64,
    owner_epoch: Option<u64>,
    permit: WritePermit,
}

/// The pinned flatten plan for one watched clone head.
#[derive(Debug)]
pub(crate) struct FlattenPlan {
    /// Inherited bytes `[0, overlap)` in the child's data-area (plaintext)
    /// coordinates: reads and copy-up compare application offsets against it.
    pub(crate) overlap: u64,
    /// Child objects to copy up: `[0, object_count)`.
    pub(crate) object_count: u64,
    /// Run the detach_child step after the copy-up.
    pub(crate) detach_child: bool,
    /// The parent chain, direct parent first.
    pub(crate) layers: Arc<[crate::image_api::ParentLayer]>,
}

/// The geometric and snapshot half of the copy-up bypass: a mutation of
/// `length` bytes at `object_offset` covers the whole `object_size` object of
/// a head without child snapshots.
fn whole_object_bypass(
    object_offset: u64,
    length: u64,
    object_size: u64,
    no_snapshots: bool,
) -> bool {
    object_offset == 0 && length == object_size && no_snapshots
}

/// The snapshot object-map states copy-up publishes for object `number`:
/// `snapshots` is `(id, object count)` oldest first. A snapshot that does not
/// cover the object is skipped and breaks the chain; the earliest covering
/// snapshot of a chain records EXISTS (it holds the copied baseline) and,
/// with fast-diff, every later one EXISTS_CLEAN (it inherits that baseline).
fn copyup_snapshot_states(
    snapshots: impl Iterator<Item = (u64, u64)>,
    number: u64,
    fast_diff: bool,
) -> Vec<(u64, ObjectState)> {
    let mut previous_baseline = false;
    snapshots
        .filter_map(|(id, count)| {
            if number >= count {
                previous_baseline = false;
                return None;
            }
            let state = if previous_baseline && fast_diff {
                ObjectState::ExistsClean
            } else {
                ObjectState::Exists
            };
            previous_baseline = true;
            Some((id, state))
        })
        .collect()
}

fn extend_materialized_prefix(
    end: &mut usize,
    object_offset: usize,
    coverage: crate::parent_read::ParentCoverage,
    quantum: usize,
) -> Result<(), c_int> {
    if quantum == 0 {
        return Err(-libc::EINVAL);
    }
    if coverage.data_end == 0 {
        return Ok(());
    }
    let prefix_end = object_offset
        .checked_add(coverage.data_end)
        .ok_or(-libc::EOVERFLOW)?;
    let rounded_end = prefix_end
        .div_ceil(quantum)
        .checked_mul(quantum)
        .ok_or(-libc::EOVERFLOW)?;
    *end = (*end).max(rounded_end);
    Ok(())
}

impl OwnerObservation for FlatImageWriter {
    fn state(&self) -> OwnerState {
        OwnerState {
            exclusive_lock: self.capabilities.exclusive_lock,
            object_map: self.capabilities.object_map,
            fast_diff: self.capabilities.fast_diff,
            object_count: self.layout.object_count(),
            flags: self.observed.observed.head.flags(),
            refresh_required: self.refresh_required,
            map_refresh_required: self.map_refresh_required,
        }
    }
    fn image_id(&self) -> &[u8] {
        &self.observed.observed.image_id
    }
    fn parts(&mut self) -> OwnerParts<'_> {
        OwnerParts {
            resources: &mut self.ownership,
            contexts: &mut self.contexts,
            watch: &self.watch,
        }
    }
    fn refresh_head(&mut self) -> Result<(), c_int> {
        self.refresh_observed()
    }
    fn map_current(&mut self) {
        self.map_refresh_required = false;
    }
}

/// One version's durable class I/O for a feature transition: header
/// `set_flags`/`set_features` plus the per-version object-map object work.
/// Production runs it under the retained owner leases; native tests record
/// it with a fake. Version IDs use NOSNAP for HEAD.
pub(crate) trait FeatureUpdateIo {
    /// Class `set_flags(value, mask)` on one version.
    fn set_flags(&mut self, snapshot_id: u64, value: u64, mask: u64) -> c_int;
    /// Class `set_features(new, mask)` on the header.
    fn set_features(&mut self, new_features: u64, mask: u64) -> c_int;
    /// Class `object_map_resize` on the version's map object with the
    /// NONEXISTENT default state.
    fn resize_map_version(&mut self, snapshot_id: u64, object_count: u64) -> c_int;
    /// Remove the version's map object; an absent object is reported as
    /// `-ENOENT`.
    fn remove_map_version(&mut self, snapshot_id: u64) -> c_int;
    /// The version's object count: its size mapped through the layout.
    fn version_object_count(&mut self, snapshot_id: u64) -> Result<u64, c_int>;
    /// JOURNALING enable pre-work: refuse a loaded cryptor, refuse a foreign
    /// leftover journal header (`-EEXIST`), create the journal.
    fn journal_enable_prepare(&mut self) -> c_int;
    /// Remove the journal this enable created after a later step failed.
    fn journal_enable_cleanup(&mut self) -> c_int;
    /// JOURNALING enable post-work: open the fresh session, then enable the
    /// pool mirror mode (a mirror error is logged, not returned).
    fn journal_enable_finish(&mut self) -> c_int;
    /// JOURNALING disable mirror stage (pre-close hook): pool mirror mode
    /// read, record veto, internal mirror disable. Returns 0 or the
    /// veto/read errno; on a veto the session stays open and nothing
    /// changes, so no session reopen path exists.
    fn journal_disable_mirror_stage(&mut self) -> c_int;
    /// JOURNALING disable pre-work: close the session (persist) and remove the
    /// journal. An error keeps the feature bit.
    fn journal_disable_prepare(&mut self) -> c_int;
}

impl FeatureUpdateIo for FlatImageWriter {
    fn set_flags(&mut self, snapshot_id: u64, value: u64, mask: u64) -> c_int {
        let input = crate::rados_context::set_flags_payload(value, mask, snapshot_id);
        self.mutate_header(c"set_flags", &input)
    }
    fn set_features(&mut self, new_features: u64, mask: u64) -> c_int {
        let mut input = [0u8; 16];
        input[..8].copy_from_slice(&new_features.to_le_bytes());
        input[8..].copy_from_slice(&mask.to_le_bytes());
        self.mutate_header(c"set_features", &input)
    }
    fn resize_map_version(&mut self, snapshot_id: u64, object_count: u64) -> c_int {
        self.contexts.resize_object_map_version(
            &self.observed.observed.image_id,
            snapshot_id,
            object_count,
            ObjectState::Nonexistent,
        )
    }
    fn remove_map_version(&mut self, snapshot_id: u64) -> c_int {
        if snapshot_id == opwire::NOSNAP {
            self.contexts
                .remove_head_object_map(&self.observed.observed.image_id)
        } else {
            self.contexts
                .remove_object_map_snapshot(&self.observed.observed.image_id, snapshot_id)
        }
    }
    fn version_object_count(&mut self, snapshot_id: u64) -> Result<u64, c_int> {
        if snapshot_id == opwire::NOSNAP {
            return Ok(self.layout.object_count());
        }
        let head = self.observed.observed.head.clone();
        let image_id = self.observed.observed.image_id.clone();
        let snapshot = self
            .contexts
            .observe_snapshot_allocated(&head, &image_id, snapshot_id)
            .map_err(snapshot_errno)?;
        Ok((*self.layout)
            .clone()
            .with_image_size(snapshot.info().image_size)
            .object_count())
    }
    fn journal_enable_prepare(&mut self) -> c_int {
        if self.cryptor.is_some() {
            return -libc::EOPNOTSUPP;
        }
        let image_id = self.observed.observed.image_id.clone();
        match crate::image_api::mirror_image_enable::journal_header_present(
            &self.contexts,
            &image_id,
        ) {
            Ok(true) => {
                // A foreign leftover holds peers, tags and uncommitted
                // entries; never remove it (J8).
                diag!(
                    "ERROR journal enable refused image={} errno={} stage=leftover",
                    String::from_utf8_lossy(&image_id),
                    -libc::EEXIST
                );
                return -libc::EEXIST;
            }
            Ok(false) => {}
            Err(status) => return status,
        }
        crate::image_api::mirror_image_enable::create_image_journal(&self.contexts, &image_id)
    }
    fn journal_enable_cleanup(&mut self) -> c_int {
        let image_id = self.observed.observed.image_id.clone();
        crate::image_api::mirror_image_enable::remove_image_journal(&self.contexts, &image_id)
    }
    fn journal_enable_finish(&mut self) -> c_int {
        if let Err(status) = self.open_journal_session() {
            return status;
        }
        let image_id = self.observed.observed.image_id.clone();
        match crate::image_api::mirror_pool::read_mirror_mode(&self.contexts) {
            Ok(crate::image_api::mirror_pool::MODE_POOL) => {
                let status = crate::image_api::mirror_image_enable::enable_journal_mirror(
                    &self.contexts,
                    &image_id,
                );
                if status != 0 {
                    diag!("WARNING RBD mirror enable after journaling failed ({status})");
                }
            }
            Ok(_) => {}
            Err(status) => diag!("WARNING RBD pool mirror mode read failed ({status})"),
        }
        0
    }
    fn journal_disable_mirror_stage(&mut self) -> c_int {
        let image_id = self.observed.observed.image_id.clone();
        // The stage's own pool/record/mirror operations run on a duplicate
        // ioctx so the retire callback can retain the writer (which owns the
        // original contexts) without a conflicting borrow.
        let contexts = match self.contexts.duplicate_metadata_pair() {
            Ok(contexts) => contexts,
            Err(error) => return context_errno(error),
        };
        crate::image_api::mirror_image_enable::journal_disable_mirror_stage(
            &contexts,
            &image_id,
            |namespace, name| self.retire_mirror_snapshot(namespace, name),
        )
    }
    fn journal_disable_prepare(&mut self) -> c_int {
        let status = match std::mem::replace(&mut self.journal, JournalLifecycle::Closed) {
            JournalLifecycle::Open(session) => session.close(),
            JournalLifecycle::Closed | JournalLifecycle::Opening => 0,
        };
        if status != 0 {
            diag!("WARNING RBD journal close before disable failed ({status})");
        }
        let image_id = self.observed.observed.image_id.clone();
        let status =
            crate::image_api::mirror_image_enable::remove_image_journal(&self.contexts, &image_id);
        if status != 0 {
            // The bit stays set; the next write re-opens and recovers.
            diag!(
                "ERROR journal remove failed image={} errno={status}",
                String::from_utf8_lossy(&image_id)
            );
        }
        status
    }
}

/// Enable executor on the owner: the pinned step order for a feature enable.
/// The request is re-derived against the current head (a concurrent owner
/// may have enabled bits since the public precheck), the object-map and
/// fast-diff request is interlocked, and the exclusive-lock dependency of
/// the resulting set is rechecked. The first error stops the sequence;
/// earlier durable steps are retained (no rollback).
pub(crate) fn feature_update_enable(
    io: &mut impl FeatureUpdateIo,
    current: u64,
    request: u64,
    snapshots: &[u64],
) -> c_int {
    let mut request = request & !current;
    if request & (FEATURE_OBJECT_MAP | FEATURE_FAST_DIFF) != 0 {
        request |= FEATURE_OBJECT_MAP | FEATURE_FAST_DIFF;
    }
    if request == 0 {
        return -libc::EINVAL;
    }
    // JOURNALING requires the exclusive lock; the same transition includes it
    // when it is missing (spec "Feature toggles").
    if request & FEATURE_JOURNALING != 0 && current & FEATURE_EXCLUSIVE_LOCK == 0 {
        request |= FEATURE_EXCLUSIVE_LOCK;
    }
    let new_features = current | request;
    let mut class_mask = request;
    let mut flags = 0u64;
    if request & (FEATURE_OBJECT_MAP | FEATURE_JOURNALING) != 0
        && new_features & FEATURE_EXCLUSIVE_LOCK == 0
    {
        return -libc::EINVAL;
    }
    if request & FEATURE_OBJECT_MAP != 0 {
        flags |= FLAG_OBJECT_MAP_INVALID;
        class_mask |= FEATURE_EXCLUSIVE_LOCK | FEATURE_FAST_DIFF;
    }
    if request & FEATURE_FAST_DIFF != 0 {
        flags |= FLAG_FAST_DIFF_INVALID;
        class_mask |= FEATURE_EXCLUSIVE_LOCK | FEATURE_OBJECT_MAP;
    }
    let journaling = request & FEATURE_JOURNALING != 0;
    if journaling {
        let status = io.journal_enable_prepare();
        if status != 0 {
            return status;
        }
    }
    let status = (|| -> c_int {
        // Object counts come from the head observation the caller validated. Each
        // header mutation below advances the header version, so a snapshot query
        // checked against that observation after the first mutation fails with
        // `-EAGAIN`; snapshot sizes are immutable, so reading them first is
        // exact and also leaves no partial durable state when a read fails.
        let mut counts = Vec::new();
        if request & FEATURE_OBJECT_MAP != 0 && current & FEATURE_OBJECT_MAP == 0 {
            for &snapshot_id in std::iter::once(&opwire::NOSNAP).chain(snapshots) {
                match io.version_object_count(snapshot_id) {
                    Ok(count) => counts.push((snapshot_id, count)),
                    Err(status) => return status,
                }
            }
        }
        // Invalid flags first, on HEAD and every snapshot: all must succeed.
        if flags != 0 {
            let status = io.set_flags(opwire::NOSNAP, flags, flags);
            if status != 0 {
                return status;
            }
            for &snapshot_id in snapshots {
                let status = io.set_flags(snapshot_id, flags, flags);
                if status != 0 {
                    return status;
                }
            }
        }
        let status = io.set_features(new_features, class_mask);
        if status != 0 {
            return status;
        }
        // Fresh maps: resize each version's map object to that version's object
        // count, default NONEXISTENT. The map stays flagged invalid;
        // rbd_rebuild_object_map is the caller's separate step.
        for (snapshot_id, count) in counts {
            let status = io.resize_map_version(snapshot_id, count);
            if status != 0 {
                return status;
            }
        }
        0
    })();
    if status != 0 {
        if journaling {
            // A later failure removes the journal this enable created; a
            // foreign leftover was refused before anything was created.
            let cleanup = io.journal_enable_cleanup();
            if cleanup != 0 {
                diag!("WARNING RBD journal enable cleanup failed ({cleanup})");
            }
        }
        return status;
    }
    if journaling {
        let status = io.journal_enable_finish();
        if status != 0 {
            return status;
        }
    }
    0
}

/// Disable executor on the owner: the pinned step order for a feature
/// disable. DEEP_FLATTEN disable is the map- and flag-free subset (header
/// mask update only). The first error stops the sequence; map removal is
/// the one step that tries every version before reporting its first other
/// error, with `-ENOENT` per object as success.
pub(crate) fn feature_update_disable(
    io: &mut impl FeatureUpdateIo,
    current: u64,
    request: u64,
    snapshots: &[u64],
) -> c_int {
    let mut request = request & current;
    if request & (FEATURE_OBJECT_MAP | FEATURE_FAST_DIFF) != 0 {
        request |= FEATURE_OBJECT_MAP | FEATURE_FAST_DIFF;
    }
    if request == 0 {
        return -libc::EINVAL;
    }
    let new_features = current & !request;
    if request & FEATURE_EXCLUSIVE_LOCK != 0
        && new_features & (FEATURE_OBJECT_MAP | FEATURE_JOURNALING) != 0
    {
        return -libc::EINVAL;
    }
    let mut class_mask = request;
    let mut flags = 0u64;
    if request
        & (FEATURE_EXCLUSIVE_LOCK | FEATURE_OBJECT_MAP | FEATURE_FAST_DIFF | FEATURE_JOURNALING)
        != 0
    {
        class_mask |= FEATURE_OBJECT_MAP | FEATURE_FAST_DIFF | FEATURE_JOURNALING;
    }
    if request & FEATURE_FAST_DIFF != 0 {
        flags |= FLAG_FAST_DIFF_INVALID;
    }
    if request & FEATURE_OBJECT_MAP != 0 {
        flags |= FLAG_OBJECT_MAP_INVALID;
    }
    if request & FEATURE_JOURNALING != 0 {
        // Mirror stage first (spec "JOURNALING feature-disable mirror
        // stage"): a veto or a pool-mode/record read error changes nothing,
        // so the session stays open and the bit is untouched. Only once the
        // stage passes is the session closed (persist) and the journal
        // removed before the feature bit is cleared; a removal error keeps
        // the bit.
        let status = io.journal_disable_mirror_stage();
        if status != 0 {
            return status;
        }
        let status = io.journal_disable_prepare();
        if status != 0 {
            return status;
        }
    }
    // Map removal per version: -ENOENT is success; the first other error is
    // reported after every removal was tried.
    if request & FEATURE_OBJECT_MAP != 0 {
        let mut failure = 0;
        for &snapshot_id in std::iter::once(&opwire::NOSNAP).chain(snapshots) {
            let status = io.remove_map_version(snapshot_id);
            if status != 0 && status != -libc::ENOENT && failure == 0 {
                failure = status;
            }
        }
        if failure != 0 {
            return failure;
        }
    }
    let status = io.set_features(new_features, class_mask);
    if status != 0 {
        return status;
    }
    if flags != 0 {
        for &snapshot_id in std::iter::once(&opwire::NOSNAP).chain(snapshots) {
            let status = io.set_flags(snapshot_id, 0, flags);
            if status != 0 {
                return status;
            }
        }
    }
    0
}

/// The journal open-on-acquire policy of one writer. A JOURNALING
/// feature-disable installs the temporary "disabled" policy (spec "mirror
/// stage" step 1) through [`Self::suppress`] before any ownership routing:
/// while a guard lives, no owner acquire of the writer (local, takeover
/// after an owner refusal, recovery worker) opens or replays the journal, so
/// a corrupt journal slated for removal cannot fail the lock acquisition.
/// The guard owns a share of the counter, so it spans writer-mutex releases
/// and restores the policy on every exit path.
#[derive(Clone, Debug, Default)]
pub(crate) struct JournalAcquirePolicy(Arc<std::sync::atomic::AtomicU32>);

impl JournalAcquirePolicy {
    pub(crate) fn suppress(&self) -> JournalAcquireSuppression {
        self.0.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        JournalAcquireSuppression(Arc::clone(&self.0))
    }

    fn suppressed(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::Acquire) != 0
    }
}

#[must_use = "the suppression ends when the guard drops"]
pub(crate) struct JournalAcquireSuppression(Arc<std::sync::atomic::AtomicU32>);

impl Drop for JournalAcquireSuppression {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// The duration of one mirror role transition on a writable handle: the
/// NON_PRIMARY bit of the handle's read-only mask stays cleared while it
/// lives, and the state is re-derived from the committed feature set when it
/// drops (success or failure), as the spec's mask restore does.
#[must_use = "the transition ends when the guard drops"]
pub(crate) struct MirrorTransition {
    writer: Arc<std::sync::Mutex<FlatImageWriter>>,
    restore: bool,
}

impl MirrorTransition {
    pub(crate) fn begin(writer: &Arc<std::sync::Mutex<FlatImageWriter>>) -> Result<Self, c_int> {
        writer
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .begin_mirror_transition()?;
        Ok(Self {
            writer: Arc::clone(writer),
            restore: true,
        })
    }

    /// Leave the contribution lifted after the transition: stock keeps the
    /// cleared NON_PRIMARY mask on the handle after a successful public mirror
    /// disable (spec "Public disable order": "On success the NON_PRIMARY
    /// contribution stays lifted for the handle").
    pub(crate) fn keep(mut self) {
        self.restore = false;
    }
}

impl Drop for MirrorTransition {
    fn drop(&mut self) {
        if !self.restore {
            return;
        }
        self.writer
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .end_mirror_transition();
    }
}

impl FlatImageWriter {
    #[cfg(feature = "lab-diagnostics")]
    pub(crate) fn arm_lab_validation_loss(&mut self, mode: u8) {
        self.lab_validation_loss = mode;
    }

    #[cfg(feature = "lab-diagnostics")]
    pub(crate) fn lab_validation_loss_remaining(&self) -> u8 {
        self.lab_validation_loss
    }

    #[cfg(feature = "lab-diagnostics")]
    pub(crate) fn inject_lab_watch_loss(&self) {
        self.watch.inject_lab_transport_loss();
    }
    pub(crate) fn validate_sparsify_size(&self, sparse_size: u64) -> c_int {
        validate_sparse_size(sparse_size, self.layout.object_size())
    }

    /// Shared requester resources for forwarding an administrative operation
    /// to the actual owner: pending-request table, notify transport, timeout
    /// and the image identity for timeout reporting.
    pub(crate) fn admin_forwarding_resources(&self) -> Result<AdminForwardingResources, c_int> {
        let requests = self.admin_requests()?;
        // The request deadline is the image's effective option, not the global
        // default: image `conf_` overrides win over pool overrides, which win
        // over the global value (default30s).
        let timeout_seconds = self
            .contexts
            .effective_rbd_uint(self.image_id(), c"rbd_request_timed_out_seconds")?;
        let timeout = std::time::Duration::from_secs(timeout_seconds);
        let transport = self
            .contexts
            .admin_operation_transport(self.image_id())
            .map_err(context_errno)?;
        Ok((requests, transport, timeout, self.image_id().to_vec()))
    }

    pub(crate) fn migration_state(&self) -> Option<u8> {
        self.migration_state
    }

    pub(crate) fn set_native_import_guard(
        &mut self,
        sequence: Option<u64>,
        expected_snapshot_ids: &[u64],
    ) -> Result<(), c_int> {
        self.refresh()?;
        let context = self.observed.observed.head.snap_context();
        let mapped_ids_match = context.ids.len() >= expected_snapshot_ids.len()
            && context.ids[context.ids.len() - expected_snapshot_ids.len()..]
                .iter()
                .copied()
                .eq(expected_snapshot_ids.iter().rev().copied());
        if context.sequence < sequence.unwrap_or(0) || !mapped_ids_match {
            return Err(-libc::ESTALE);
        }
        self.lane.set_migration_snapc_guard(sequence)
    }

    pub(crate) fn take_native_import_guard_failure(&mut self) -> bool {
        self.lane.take_migration_guard_failure()
    }

    pub(crate) fn attach_updates(&self, updates: Arc<crate::rados_context::ImageUpdates>) {
        self.watch.attach_updates(updates);
    }

    pub(crate) fn attach_admin(&self, service: &Arc<crate::rados_context::AdminService>) {
        self.watch.attach_admin(service);
    }

    pub(crate) fn admin_registered_check(&self) -> Arc<dyn Fn() -> bool + Send + Sync> {
        self.watch.registered_check()
    }

    /// Remote execution may validate an existing owner, never acquire a new
    /// lease after its queued request lost authority.
    pub(crate) fn check_admin_owner(&mut self) -> Result<(), c_int> {
        if !self.ownership.has_owner() {
            return Err(-crate::ERESTART);
        }
        if let Some(owner) = &mut self.ownership.mapped {
            return owner.check_authority(&self.watch);
        }
        let status = self.watch.check();
        if status < 0 {
            return Err(status);
        }
        let lease = self.ownership.header.as_mut().ok_or(-crate::ERESTART)?;
        let status = lease.lease.check();
        if status == 0 { Ok(()) } else { Err(status) }
    }

    pub(crate) fn managed_owner(&self) -> Arc<crate::rados_context::ManagedOwner> {
        self.watch.managed_owner()
    }

    /// Unknown operation-feature bits disable supported administrative
    /// mutations while leaving ordinary DATA I/O available.
    pub(crate) fn operations_disabled(&self) -> bool {
        operations_disabled(self.observed.observed.head.op_features())
    }

    /// The one image-level read-only state of this writer, recomputed on every
    /// refresh from the NON_PRIMARY feature (USER read-only handles have no
    /// writer at all). Every mutating entry point tests it at its stock
    /// position; the DATA path tests it in [`Self::ensure_data_owner`].
    pub(crate) fn read_only(&self) -> bool {
        self.read_only
    }

    /// The stock read-only refusal, `-EROFS`, without touching storage.
    pub(crate) fn refuse_read_only(&self) -> Result<(), c_int> {
        if self.read_only {
            Err(-libc::EROFS)
        } else {
            Ok(())
        }
    }

    /// Deliver one test header notification and refresh: the state a peer's
    /// promote or demote produces on an open handle.
    #[cfg(test)]
    pub(crate) fn for_test_deliver_notification(&mut self) -> Result<(), c_int> {
        self.watch.for_test_deliver_notification();
        self.refresh()
    }

    /// Enter a mirror role transition: clear the NON_PRIMARY bit of this
    /// handle's read-only mask and re-derive the state (ffi-mirror-image-promote.md
    /// "Handle state of promote/demote").
    /// The transition therefore runs on a writable view and may create
    /// exclusive-lock ownership like an ordinary writable open, exactly as the
    /// reference's cleared mask does for its duration.
    pub(crate) fn begin_mirror_transition(&mut self) -> Result<(), c_int> {
        if self.read_only_mask_cleared {
            return Ok(());
        }
        self.read_only_mask_cleared = true;
        if let Err(status) = self.refresh_observed() {
            self.read_only_mask_cleared = false;
            return Err(status);
        }
        Ok(())
    }

    /// Restore the read-only mask after a mirror role transition and re-derive
    /// the state from the current header: a successful promote leaves the
    /// handle writable, a demote (or a failed promote) makes it read-only
    /// again. A failed re-derivation keeps the handle read-only; the pending
    /// refresh re-derives it on the next success.
    pub(crate) fn end_mirror_transition(&mut self) {
        if !self.read_only_mask_cleared {
            return;
        }
        self.read_only_mask_cleared = false;
        if let Err(status) = self.refresh_observed() {
            diag!(
                "WARNING RBD mirror transition read-only re-derivation failed ({status}); handle stays read-only"
            );
            self.read_only = true;
        }
    }

    /// Retain a group exclusion only for images with an exclusive-lock object.
    pub(crate) fn block_group_requests(
        &self,
    ) -> Result<Option<crate::rados_context::RequestBlock>, c_int> {
        self.block_peer_requests(-libc::EBUSY)
    }

    /// Block forwarded peer requests with `status` while the guard lives,
    /// for images with an exclusive-lock object. Mirror demote and the
    /// promote snapshot steps use status 0: blocked peers get an empty
    /// acknowledgement and retry instead of an error.
    pub(crate) fn block_peer_requests(
        &self,
        status: c_int,
    ) -> Result<Option<crate::rados_context::RequestBlock>, c_int> {
        if self.capabilities.exclusive_lock {
            self.watch.managed_owner().block_requests(status).map(Some)
        } else {
            Ok(None)
        }
    }

    pub(crate) fn attach_recovery(&self, callback: Arc<dyn Fn() + Send + Sync>) {
        self.watch.attach_recovery(callback);
    }

    pub(crate) fn recover_watch(
        &mut self,
        closing: &dyn Fn() -> bool,
    ) -> Result<c_int, crate::rados_context::RecoveryCancelled> {
        let status = self.watch.rewatch(closing);
        self.require_refresh();
        self.map_refresh_required = self.ownership.mapped.is_some();
        status.map(|status| if status < 0 { status } else { 0 })
    }

    pub(crate) fn publish_recovery_update(&self) {
        self.watch.publish_recovery_update();
    }

    /// Invalidate the public writer's cached view after a forwarded admin
    /// result. The local update event makes readers refresh even when the
    /// remote operation failed after partial object work.
    pub(crate) fn publish_forwarded_admin_result(&mut self) {
        self.require_refresh();
        self.map_refresh_required = self.ownership.mapped.is_some();
        self.watch.publish_recovery_update();
    }

    /// In-place cookie replacement preserves map ownership and existing DATA
    /// operations. A failure requests a separate drained release/acquire.
    pub(crate) fn recover_owner_cookie(&mut self) -> c_int {
        let status = self.ownership.reacquire_cookie(&self.watch);
        if status != 0 {
            return status;
        }
        self.refresh().map_or_else(|status| status, |_| 0)
    }

    pub(crate) fn recovery_has_owner(&self) -> bool {
        self.ownership.has_owner()
    }

    pub(crate) fn recovery_has_prepared_owner(&self) -> bool {
        self.ownership.has_prepared_owner()
    }

    /// Call only after the image's captured durable write prefix has settled.
    /// Writes have no client writeback cache: settling their tickets is their
    /// DATA durability fence. Notification completion remains a separate fence.
    pub(crate) fn recover_owner_drained(
        &mut self,
        reacquire: bool,
        closing: &dyn Fn() -> bool,
    ) -> Result<c_int, crate::rados_context::RecoveryCancelled> {
        let status = self.watch.flush_announcements();
        if status != 0 {
            return Ok(status);
        }
        let status = self.release_owner();
        if status != 0 {
            return Ok(status);
        }
        let status = self.watch.flush_announcements();
        if status != 0 {
            return Ok(status);
        }
        self.require_refresh();
        self.map_refresh_required = false;
        if !reacquire {
            return Ok(0);
        }
        if closing() {
            return Err(crate::rados_context::RecoveryCancelled);
        }
        Ok(self.ensure_owner().map_or_else(|status| status, |_| 0))
    }

    /// The head is a clone: parent-backed reads must not use the
    /// head-only writer read.
    pub fn has_parent(&self) -> bool {
        self.parent_spec.is_some()
    }

    /// Refresh and capture the current destination head size plus every
    /// snapshot in the same watched SnapContext, in ascending ID order.
    pub(crate) fn migration_destination_geometry(
        &mut self,
    ) -> Result<(u64, Vec<(u64, u64)>), c_int> {
        self.refresh()?;
        let image_id = self.observed.observed.image_id.clone();
        let head = self.observed.observed.head.clone();
        let mut snapshots = Vec::new();
        snapshots
            .try_reserve_exact(head.snap_context().ids.len())
            .map_err(|_| -libc::ENOMEM)?;
        for id in head.snap_context().ids.iter().rev() {
            let snapshot = self
                .contexts
                .observe_snapshot_allocated(&head, &image_id, *id)
                .map_err(snapshot_errno)?;
            snapshots.push((*id, snapshot.info().image_size));
        }
        Ok((head.header().size, snapshots))
    }

    /// Stripe-period size used by copy progress and sparse range planning.
    pub(crate) fn copy_period(&self) -> u64 {
        self.layout.stripe_unit() * self.layout.stripe_count()
    }

    /// The destination format that copyup encrypts DATA extents with, and its
    /// DATA offset. `None` keeps the raw copy (no format loaded).
    pub(crate) fn cryptor_encryption(&self) -> Option<(&rustyrbd::luks::Cryptor, u64)> {
        self.cryptor
            .as_deref()
            .map(|crypto| (crypto, crypto.data_offset()))
    }

    /// Install a client-side LUKS cryptor so subsequent data I/O is
    /// encrypted/decrypted and shifted by the LUKS data offset.
    pub fn set_cryptor(&mut self, cryptor: rustyrbd::luks::Cryptor) {
        self.cryptor = Some(Arc::new(cryptor));
        self.invalidate_views();
    }

    /// Remove the installed cryptor, restoring plain data I/O.
    pub fn clear_cryptor(&mut self) {
        self.cryptor = None;
        self.invalidate_views();
    }

    /// Install the cryptors of the observed parent snapshots, in chain order.
    pub(crate) fn set_parent_cryptors(
        &mut self,
        cryptors: Vec<Option<Arc<rustyrbd::luks::Cryptor>>>,
    ) {
        self.parent_cryptors = cryptors;
        self.invalidate_views();
    }

    /// The current metadata epoch of this writer's derived caches; see the
    /// `view_epoch` field for the edges that advance it.
    #[cfg(all(test, feature = "experimental-aio"))]
    pub(crate) fn view_epoch(&self) -> u64 {
        self.view_epoch
    }

    /// Advance the metadata epoch: every cache derived from the previous
    /// head observation, cryptors or lock ownership is stale from now on.
    fn invalidate_views(&mut self) {
        self.view_epoch = self.view_epoch.wrapping_add(1);
        self.parent_layers = None;
        self.snapshot_sizes = None;
        // the published read admission carries the epoch: a lock-free AIO read must not reuse the old one
        #[cfg(feature = "experimental-aio")]
        self.publish_read_admission();
    }

    /// Mark the cached head observation stale and withdraw the published read
    /// admission: until a refresh succeeds, an AIO read must take the writer
    /// mutex instead of reusing a head the writer already knows is superseded.
    fn require_refresh(&mut self) {
        self.refresh_required = true;
        #[cfg(feature = "experimental-aio")]
        self.read_admission.withdraw();
    }

    /// The installed cryptor, if any.
    pub fn cryptor(&self) -> Option<&rustyrbd::luks::Cryptor> {
        self.cryptor.as_deref()
    }

    /// Logical capacity after refreshing raw geometry and reserving crypto metadata.
    pub(crate) fn logical_size(&mut self) -> Result<u64, c_int> {
        let size = self.current()?.1.image_size();
        size.checked_sub(
            self.cryptor
                .as_ref()
                .map_or(0, |crypto| crypto.data_offset()),
        )
        .ok_or(-libc::EIO)
    }

    /// The raw start of a logical DATA offset: the ciphertext of an encrypted
    /// head begins at its LUKS data offset, a raw head maps one to one.
    #[cfg(feature = "experimental-aio")]
    pub(crate) fn raw_offset(&self, offset: u64) -> Result<u64, c_int> {
        offset
            .checked_add(
                self.cryptor
                    .as_ref()
                    .map_or(0, |crypto| crypto.data_offset()),
            )
            .ok_or(-libc::EOVERFLOW)
    }
    /// Validate the preprocessing errors that precede a DATA policy refusal.
    /// This never obtains ownership or mutates DATA and is used only on the
    /// refused path, outside the activity mutex and before ticket issuance.
    pub(crate) fn validate_data_request(
        &mut self,
        offset: u64,
        request: DataRequest,
    ) -> Result<(), c_int> {
        let length = request.length()?;
        if length == 0 {
            return Ok(());
        }
        let encrypted = self.cryptor.is_some();
        let offset = if let Some(crypto) = &self.cryptor {
            // The crypto layer never refuses these requests: unaligned writes
            // and compare-and-write use read-modify-write, and writesame and
            // zero-sparse are converted to writes. The only preprocessing
            // errors are argument errors (the shifted offset overflowing) and
            // the data-size clip below.
            offset
                .checked_add(crypto.data_offset())
                .ok_or(-libc::EINVAL)?
        } else {
            offset
        };
        // Clipping does not require a live ownership watch. During temporary
        // watch loss current() observes metadata independently, allowing the
        // caller to join re-registration/acquisition instead of failing early.
        let layout = self.current()?.1;
        if offset >= layout.image_size() {
            return Err(-libc::EINVAL);
        }
        // The encrypted compare-and-write runs its own stock-conforming
        // extent check on the shifted layout; only the plain path is pre-checked.
        if !encrypted && matches!(request, DataRequest::Compare { .. }) {
            let accepted = length.min(layout.image_size() - offset);
            let extent = layout.first_extent(offset, accepted).ok_or(-libc::EIO)?;
            if extent.length != accepted {
                return Err(-libc::EINVAL);
            }
        }
        Ok(())
    }

    /// Application DATA dispatch may acquire automatically only under Automatic
    /// policy. Administrative acquire and existing-owner recovery bypass this
    /// gate; a cached valid owner remains usable under every policy.
    ///
    /// This is the one writer admission point of every DATA mutation: the
    /// read-only state refuses `-EROFS` here, after each entry point's own
    /// clipping and argument errors, so no ownership is attempted.
    pub(crate) fn ensure_data_owner(&mut self) -> Result<(), c_int> {
        self.refuse_read_only()?;
        if self.capabilities.exclusive_lock
            && self.ownership.mapped.is_none()
            && self.ownership.header.is_none()
        {
            let status = self.watch.check();
            if status < 0 {
                return Err(status);
            }
            if !self.watch.managed_owner().may_auto_request() {
                return Err(-libc::EROFS);
            }
        }
        self.ensure_owner()
    }

    pub(crate) fn has_exclusive_lock_feature(&self) -> bool {
        self.capabilities.exclusive_lock
    }

    pub(crate) fn admin_requests(&self) -> Result<Arc<rustyrbd::AdminRequests>, c_int> {
        self.watch.admin_requests()
    }

    /// Rollback's scoped prepare_image_update uses managed TRY, not a peer
    /// handoff. Already prepared owners still undergo the writer's ordinary
    /// authority/map validation outside the helper's completion normalization.
    fn prepare_local_try_update(&mut self) -> Result<(), c_int> {
        let managed = self.watch.managed_owner();
        if !self.capabilities.exclusive_lock || managed.accepts_general_requests() {
            return self.ensure_owner();
        }
        let prepared = self.recovery_has_prepared_owner();
        let requests = managed.block_requests(0)?;
        let acquired = if prepared {
            Ok(())
        } else {
            self.try_owner_map_geometry(MapGeometry::Current)
        };
        drop(requests);
        local_try_completion(
            acquired.map_or_else(OwnerAcquireError::status, |()| 0),
            self.recovery_has_prepared_owner(),
            managed.unlocked_op_error(),
        )?;
        if prepared {
            self.ensure_owner()
        } else {
            Ok(())
        }
    }

    fn ensure_owner(&mut self) -> Result<(), c_int> {
        self.ensure_owner_map_geometry(MapGeometry::Current)
    }

    fn ensure_owner_map_geometry(&mut self, geometry: MapGeometry) -> Result<(), c_int> {
        self.try_owner_map_geometry(geometry)
            .map_err(OwnerAcquireError::status)
    }

    /// The "disabled" journal policy for one owner acquisition of a
    /// JOURNALING feature-disable (`active`); `None` for every other request.
    pub(crate) fn disabled_journal_policy(
        &self,
        active: bool,
    ) -> Option<JournalAcquireSuppression> {
        active.then(|| self.journal_policy.suppress())
    }

    fn try_owner_map_geometry(&mut self, geometry: MapGeometry) -> Result<(), OwnerAcquireError> {
        crate::image_owner::prepare_owner(self, geometry == MapGeometry::Current)?;
        if self.capabilities.journaling
            && !self.journal_policy.suppressed()
            && let Err(status) = self.open_journal_session()
        {
            // The acquisition fails loudly (`recover` logged the diagnostic)
            // and the owner is released through the single release path.
            let release = self.release_owner();
            if release != 0 {
                diag!("WARNING RBD journal acquire release failed ({release})");
            }
            return Err(status.into());
        }
        Ok(())
    }

    /// Open and recover the journal of a just-prepared owner (spec hook 2).
    ///
    /// Runs only from `Closed`; replay's own data path observes `Opening`
    /// and does not recurse into acquisition. A failed open leaves the
    /// session absent so the next acquisition starts over, and returns the
    /// recovery errno unchanged (`-EBADMSG` is never mapped).
    fn open_journal_session(&mut self) -> Result<(), c_int> {
        if !matches!(self.journal, JournalLifecycle::Closed) {
            return Ok(());
        }
        self.journal = JournalLifecycle::Opening;
        let opened = self.open_journal_session_from_opening();
        if opened.is_err() {
            self.journal = JournalLifecycle::Closed;
        }
        opened
    }

    fn open_journal_session_from_opening(&mut self) -> Result<(), c_int> {
        let image_id = self.observed.observed.image_id.clone();
        let backend = match RadosJournalBackend::open(&self.contexts, &image_id) {
            Ok(backend) => backend,
            Err(errno) => {
                diag!(
                    "ERROR journal recovery failed image={} errno={errno} stage=backend",
                    String::from_utf8_lossy(&image_id)
                );
                return Err(errno);
            }
        };
        let config = match self.journal_config() {
            Ok(config) => config,
            Err(errno) => {
                diag!(
                    "ERROR journal recovery failed image={} errno={errno} stage=config",
                    String::from_utf8_lossy(&image_id)
                );
                return Err(errno);
            }
        };
        self.journal_replay = true;
        let opened = {
            // Spec ffi-journal-io behaviour 5: without a loaded format the
            // replay must not apply DATA over an encryption header. The probe
            // is one small raw read on the acquisition path.
            let header = if self.cryptor.is_some() {
                None
            } else {
                match crate::image_api::probe_raw_header(&self.layout, &self.contexts) {
                    Ok(header) => Some(header),
                    Err(errno) => {
                        self.journal_replay = false;
                        diag!(
                            "ERROR journal recovery failed image={} errno={errno} stage=header-probe",
                            String::from_utf8_lossy(&image_id)
                        );
                        return Err(errno);
                    }
                }
            };
            let mut target = crate::journal_session::PlaintextReplayInterlock::new(
                self,
                String::from_utf8_lossy(&image_id).into_owned(),
                header,
            );
            JournalSession::open(backend, &mut target, config, SystemClock::new())
        };
        self.journal_replay = false;
        let session = opened.map_err(|error| error.errno)?;
        self.journal = JournalLifecycle::Open(Box::new(session));
        Ok(())
    }

    /// Effective writer journal configuration (`rbd_journal_commit_age` and
    /// `rbd_journal_max_payload_bytes`, including image/pool overrides).
    fn journal_config(&self) -> Result<JournalWriterConfig, c_int> {
        let image_id = &self.observed.observed.image_id;
        let age = self
            .contexts
            .effective_rbd_string(image_id, c"rbd_journal_commit_age")?;
        let seconds = age.trim().parse::<f64>().map_err(|_| -libc::EINVAL)?;
        let commit_age =
            std::time::Duration::try_from_secs_f64(seconds).map_err(|_| -libc::EINVAL)?;
        Ok(JournalWriterConfig {
            commit_age,
            max_payload_bytes: self
                .contexts
                .effective_rbd_uint(image_id, c"rbd_journal_max_payload_bytes")?,
            image_id: String::from_utf8_lossy(image_id).into_owned(),
        })
    }

    fn drop_oversized_map(&mut self) -> Result<(), c_int> {
        crate::image_owner::drop_oversized_map(self)
    }

    fn invalidate_oversized_header(&mut self) -> Result<(), c_int> {
        crate::image_owner::invalidate_oversized_header(self)
    }

    fn object_map_available(&self) -> bool {
        self.ownership.mapped.is_some()
    }

    /// Mutate under the authority already acquired before write admission.
    fn mutate_header(&mut self, method: &std::ffi::CStr, input: &[u8]) -> c_int {
        let status = if let Some(owner) = &mut self.ownership.mapped {
            owner.leases.header_lease.mutate(method, input)
        } else if let Some(lease) = &mut self.ownership.header {
            lease.lease.mutate(method, input)
        } else if self.capabilities.exclusive_lock {
            -libc::EINVAL
        } else {
            // A format-1 header is keyed by its name, a format-2 one by its
            // image ID (`HeadSource::header_object`); both carry an empty
            // SnapContext (`write_class_on_metadata_object`).
            match self
                .head_source()
                .unwrap_or(HeadSource::V2)
                .header_object(&self.observed.observed.image_id)
            {
                Ok(object) => self
                    .contexts
                    .write_metadata_class_object(&object, c"rbd", method, input),
                Err(status) => status,
            }
        };
        if status == 0 {
            self.require_refresh();
        }
        status
    }

    pub(crate) fn commit_native_import_executed(&mut self) -> c_int {
        // Validate existing managed authority; final publication must not
        // reacquire a lease after the history-copy epoch lost ownership.
        if self.capabilities.exclusive_lock
            && let Err(status) = self.check_admin_owner()
        {
            return status;
        }
        if !matches!(
            self.purpose,
            WritePurpose::NativeImport | WritePurpose::MigrationDestination
        ) || self.migration_state != Some(crate::image_api::migration::MIGRATION_STATE_EXECUTING)
        {
            return -libc::EINVAL;
        }
        let status = self.mutate_header(
            c"migration_set_state",
            &[
                crate::image_api::migration::MIGRATION_STATE_EXECUTED,
                0,
                0,
                0,
                0,
            ],
        );
        if status == 0 {
            self.migration_state = Some(crate::image_api::migration::MIGRATION_STATE_EXECUTED);
            #[cfg(feature = "experimental-aio")]
            self.publish_read_admission();
        }
        status
    }

    /// One owner-worker attempt, retaining raw-header versus setup errors.
    pub(crate) fn try_acquire_managed_owner(&mut self) -> Result<(), OwnerAcquireError> {
        self.try_acquire_managed_owner_for(false)
    }

    /// [`Self::try_acquire_managed_owner`] for an object-map rebuild, which
    /// loads the map without requiring it to cover the current object count.
    pub(crate) fn try_acquire_managed_owner_for(
        &mut self,
        rebuild: bool,
    ) -> Result<(), OwnerAcquireError> {
        self.refresh().map_err(OwnerAcquireError::from)?;
        if !self.capabilities.exclusive_lock {
            return Err((-libc::EINVAL).into());
        }
        let status = self.watch.flush_announcements();
        if status != 0 {
            return Err(status.into());
        }
        self.try_owner_map_geometry(if rebuild {
            MapGeometry::Rebuild
        } else {
            MapGeometry::Current
        })
    }

    /// Snapshot a dedicated notify context before dropping the writer mutex.
    pub(crate) fn peer_request_transport(
        &self,
    ) -> Result<crate::rados_context::LockRequestTransport, c_int> {
        self.contexts
            .owner_request_transport(&self.observed.observed.image_id, self.watch.client_id())
            .map_err(context_errno)
    }

    /// Retain a private sender context and current watch identity without
    /// holding the writer mutex during application quiesce callbacks.
    pub(crate) fn quiesce_request_transport(
        &mut self,
    ) -> Result<crate::rados_context::QuiesceRequestTransport, c_int> {
        // Snapshot execution prepares actual local authority before quiesce.
        // A remote admin owner must eventually execute this stage on its own
        // context; requester forwarding remains a separate routing layer.
        self.refresh()?;
        self.ensure_owner()?;
        self.group_quiesce_request_transport()
    }

    /// Group quiesce precedes the all-member ownership barrier. Retain sender
    /// identity/configuration without acquiring this member early.
    pub(crate) fn group_quiesce_request_transport(
        &mut self,
    ) -> Result<crate::rados_context::QuiesceRequestTransport, c_int> {
        self.refresh()?;
        let attempts = self.contexts.effective_rbd_uint(
            &self.observed.observed.image_id,
            c"rbd_quiesce_notification_attempts",
        )?;
        // The request addresses the watched header object: `<name>.rbd` for a
        // format-1 head, `rbd_header.<id>` for a format-2 head.
        self.contexts.quiesce_request_transport(
            self.watch.header_object(),
            self.watch.client_id(),
            attempts,
        )
    }

    /// Release an existing owner: close (persist) the journal, then release
    /// the lock leases. Every release path goes through this function (spec
    /// hook 3), so the journal commit always precedes the lock release.
    pub(crate) fn release_owner(&mut self) -> c_int {
        self.invalidate_views();
        let watch = &self.watch;
        let ownership = &mut self.ownership;
        release_owner_sequence(&mut self.journal, || {
            ownership.release(&watch.managed_owner())
        })
    }

    fn prepare_default_object(&mut self, object_number: u64) -> Result<(), c_int> {
        self.ensure_owner()?;
        self.prepare_owned_default_object(object_number)
    }

    /// Batched form of the fast-diff clean-marker clear for the objects of one
    /// pipelined write: one conditional class update marks every
    /// `EXISTS_CLEAN` object of the range `EXISTS` (RBDIO-4). Callers only
    /// pass a run whose in-memory state is `EXISTS_CLEAN`; `owner.update`
    /// records the transition in memory too.
    fn prepare_owned_clean_range(&mut self, range: std::ops::Range<u64>) -> Result<(), c_int> {
        let Some(owner) = &mut self.ownership.mapped else {
            return Ok(());
        };
        if range.start >= range.end {
            return Ok(());
        }
        match owner.update(
            &self.watch,
            range,
            ObjectState::Exists,
            Some(ObjectState::ExistsClean),
        ) {
            0 => Ok(()),
            status => Err(status),
        }
    }

    fn prepare_owned_default_object(&mut self, object_number: u64) -> Result<(), c_int> {
        let Some(owner) = &mut self.ownership.mapped else {
            return Ok(());
        };
        let current = owner.map.state(object_number).ok_or(-libc::EIO)?;
        let next = match current {
            ObjectState::Nonexistent => Some(ObjectState::Pending),
            ObjectState::ExistsClean => Some(ObjectState::Exists),
            ObjectState::Exists | ObjectState::Pending => None,
        };
        if let Some(next) = next {
            let status = owner.update(
                &self.watch,
                object_number..object_number + 1,
                next,
                Some(current),
            );
            if status != 0 {
                return Err(status);
            }
            owner
                .map
                .note_confirmed_state(object_number, next)
                .map_err(|_| -libc::EIO)?;
        }
        Ok(())
    }

    /// Batched form of [`Self::prepare_owned_default_object`] for the whole
    /// object range of one write (adr 0532 am. 2): one conditional class
    /// update marks every NONEXISTENT object of the range PENDING. Callers
    /// only use it when every object of the range is NONEXISTENT.
    fn prepare_owned_default_range(&mut self, range: std::ops::Range<u64>) -> Result<(), c_int> {
        let Some(owner) = &mut self.ownership.mapped else {
            return Ok(());
        };
        if range.start >= range.end {
            return Ok(());
        }
        match owner.update(
            &self.watch,
            range,
            ObjectState::Pending,
            Some(ObjectState::Nonexistent),
        ) {
            0 => Ok(()),
            status => Err(status),
        }
    }

    /// Batched form of [`Self::finish_default_object`]: one conditional class
    /// update finalizes every PENDING object of the range to EXISTS.
    fn finish_default_range(&mut self, range: std::ops::Range<u64>) -> Result<(), c_int> {
        let Some(owner) = &mut self.ownership.mapped else {
            return Ok(());
        };
        if range.start >= range.end {
            return Ok(());
        }
        match owner.update(
            &self.watch,
            range,
            ObjectState::Exists,
            Some(ObjectState::Pending),
        ) {
            0 => Ok(()),
            status => Err(status),
        }
    }

    fn finish_default_object(&mut self, object_number: u64) -> Result<(), c_int> {
        let Some(owner) = &mut self.ownership.mapped else {
            return Ok(());
        };
        if owner.map.state(object_number) != Some(ObjectState::Pending) {
            return Ok(());
        }
        let status = owner.update(
            &self.watch,
            object_number..object_number + 1,
            ObjectState::Exists,
            Some(ObjectState::Pending),
        );
        if status != 0 {
            return Err(status);
        }
        owner
            .map
            .note_confirmed_state(object_number, ObjectState::Exists)
            .map_err(|_| -libc::EIO)
    }

    fn finish_default_remove(&mut self, object_number: u64) -> Result<(), c_int> {
        let Some(owner) = &mut self.ownership.mapped else {
            return Ok(());
        };
        let current = owner.map.state(object_number).ok_or(-libc::EIO)?;
        if current == ObjectState::Nonexistent {
            return Ok(());
        }
        let status = owner.update(
            &self.watch,
            object_number..object_number + 1,
            ObjectState::Nonexistent,
            Some(current),
        );
        if status != 0 {
            return Err(status);
        }
        owner
            .map
            .note_confirmed_state(object_number, ObjectState::Nonexistent)
            .map_err(|_| -libc::EIO)
    }

    fn pend_default_remove(&mut self, object_number: u64) -> Result<(), c_int> {
        let Some(owner) = &mut self.ownership.mapped else {
            return Ok(());
        };
        let current = owner.map.state(object_number).ok_or(-libc::EIO)?;
        if matches!(current, ObjectState::Nonexistent | ObjectState::Pending) {
            return Ok(());
        }
        let status = owner.update(
            &self.watch,
            object_number..object_number + 1,
            ObjectState::Pending,
            Some(current),
        );
        if status != 0 {
            return Err(status);
        }
        owner
            .map
            .note_confirmed_state(object_number, ObjectState::Pending)
            .map_err(|_| -libc::EIO)
    }

    fn restore_default_object(
        &mut self,
        object_number: u64,
        original: ObjectState,
    ) -> Result<(), c_int> {
        let Some(owner) = &mut self.ownership.mapped else {
            return Ok(());
        };
        let current = owner.map.state(object_number).ok_or(-libc::EIO)?;
        if current == original {
            return Ok(());
        }
        let status = owner.update(
            &self.watch,
            object_number..object_number + 1,
            original,
            Some(current),
        );
        if status != 0 {
            return Err(status);
        }
        owner
            .map
            .note_confirmed_state(object_number, original)
            .map_err(|_| -libc::EIO)
    }

    fn resize_default_map(&mut self, object_count: u64) -> c_int {
        self.resize_map(object_count, MapResize::Data)
    }

    fn resize_map(&mut self, object_count: u64, purpose: MapResize) -> c_int {
        let Some(owner) = &mut self.ownership.mapped else {
            return -libc::EINVAL;
        };
        let status = match purpose {
            MapResize::Data => owner.leases.map_access.resize(
                &self.watch,
                &mut owner.leases.header_lease,
                object_count,
                ObjectState::Nonexistent,
            ),
            MapResize::Rebuild => owner.leases.map_access.resize_for_rebuild(
                &self.watch,
                &mut owner.leases.header_lease,
                object_count,
                ObjectState::Nonexistent,
            ),
        };
        if status != 0 {
            return status;
        }
        let map = match owner.leases.map_access.load(
            &self.watch,
            &mut owner.leases.header_lease,
            object_count,
            true,
            self.observed.observed.head.flags(),
        ) {
            Ok(map) => map,
            Err(status) => return status,
        };
        owner.map = map;
        0
    }

    fn reload_default_map(&mut self) -> Result<(), c_int> {
        self.reload_default_map_geometry(MapGeometry::Current)
    }

    fn reload_default_map_geometry(&mut self, geometry: MapGeometry) -> Result<(), c_int> {
        let owner = self.ownership.mapped.as_mut().ok_or(-libc::EINVAL)?;
        owner.map = owner.leases.map_access.load(
            &self.watch,
            &mut owner.leases.header_lease,
            self.layout.object_count(),
            geometry == MapGeometry::Current,
            self.observed.observed.head.flags(),
        )?;
        Ok(())
    }

    /// Pin a HEAD rebuild scan. The caller releases the writer mutex while
    /// enumerating revisions and invoking application progress callbacks.
    pub(crate) fn prepare_object_map_rebuild(&mut self) -> Result<ObjectMapRebuildScan, c_int> {
        self.refresh()?;
        if self.operations_disabled() {
            return Err(-libc::EROFS);
        }
        if !self.capabilities.object_map {
            return Err(-libc::EINVAL);
        }
        self.ensure_owner_map_geometry(MapGeometry::Rebuild)?;
        if !self.object_map_available() {
            return Err(-libc::EINVAL);
        }
        let generation = self.observed.generation();
        let permit = self.watch.admit_write(generation).map_err(watched_errno)?;
        let contexts = self
            .contexts
            .duplicate_write_pair()
            .map_err(context_errno)?;
        contexts.select_data_snapshot(u64::MAX);
        let plan = rustyrbd::ObjectMapRebuild::new(
            &self.observed.observed.head.snap_context().ids,
            u64::MAX - 1,
            self.capabilities.fast_diff,
        )
        .map_err(map_decode_errno)?;
        let map = LoadedObjectMap::filled(self.layout.object_count(), ObjectState::Nonexistent)
            .map_err(map_decode_errno)?;
        Ok(ObjectMapRebuildScan {
            contexts,
            layout: Arc::clone(&self.layout),
            plan,
            map,
            permit,
            generation,
            managed: self.managed_owner(),
            expected_owner: self.managed_owner().epoch(),
        })
    }

    /// Pin a read-only object-map consistency scan (spec section 11,
    /// `check_object_map`). Same owner acquisition, geometry and write
    /// admission as a rebuild; the stored map is kept as the claim and the
    /// walk fills a second map with the confirmed object states.
    #[cfg(feature = "librbd-cxx")]
    pub(crate) fn prepare_object_map_check(&mut self) -> Result<ObjectMapCheckScan, c_int> {
        self.refresh()?;
        if self.operations_disabled() {
            return Err(-libc::EROFS);
        }
        if !self.capabilities.object_map {
            return Err(-libc::EINVAL);
        }
        self.ensure_owner_map_geometry(MapGeometry::Rebuild)?;
        if !self.object_map_available() {
            return Err(-libc::EINVAL);
        }
        let generation = self.observed.generation();
        let permit = self.watch.admit_write(generation).map_err(watched_errno)?;
        let contexts = self
            .contexts
            .duplicate_write_pair()
            .map_err(context_errno)?;
        contexts.select_data_snapshot(u64::MAX);
        let plan = rustyrbd::ObjectMapRebuild::new(
            &self.observed.observed.head.snap_context().ids,
            u64::MAX - 1,
            self.capabilities.fast_diff,
        )
        .map_err(map_decode_errno)?;
        let claimed = self
            .ownership
            .mapped
            .as_ref()
            .ok_or(-libc::EINVAL)?
            .map
            .clone();
        let actual = LoadedObjectMap::filled(self.layout.object_count(), ObjectState::Nonexistent)
            .map_err(map_decode_errno)?;
        Ok(ObjectMapCheckScan {
            contexts,
            layout: Arc::clone(&self.layout),
            plan,
            claimed,
            actual,
            permit,
            generation,
            managed: self.managed_owner(),
            expected_owner: self.managed_owner().epoch(),
        })
    }

    /// Set the object-map INVALID flag through the held header lease: the
    /// same flag `commit_object_map_rebuild` clears (spec section 11 step 4).
    /// The cached map stays but is no longer trusted for shortcuts.
    #[cfg(feature = "librbd-cxx")]
    pub(crate) fn invalidate_object_map(&mut self) -> Result<(), c_int> {
        let watch = &self.watch;
        let owner = self.ownership.mapped.as_mut().ok_or(-libc::EINVAL)?;
        let status = owner
            .leases
            .map_access
            .invalidate_owned(watch, &mut owner.leases.header_lease);
        if status != 0 {
            return Err(status);
        }
        self.require_refresh();
        Ok(())
    }

    /// Prepare the same revision scan for a request accepted by this owner.
    /// This path validates already-held ownership and the actual map lease; it
    /// never runs local full-owner preparation or acquires a replacement.
    pub(crate) fn prepare_forwarded_object_map_rebuild(
        &mut self,
        expected_owner: u64,
    ) -> Result<ObjectMapRebuildScan, c_int> {
        let managed = self.managed_owner();
        if managed.epoch() != expected_owner || managed.admin_admission() != Ok(true) {
            return Err(-crate::ERESTART);
        }
        self.refresh()?;
        if managed.epoch() != expected_owner || managed.admin_admission() != Ok(true) {
            return Err(-crate::ERESTART);
        }
        if self.operations_disabled() {
            return Err(-libc::EROFS);
        }
        if !self.capabilities.object_map {
            return Err(-libc::EINVAL);
        }
        self.check_admin_owner()?;
        if !self.object_map_available() {
            return Err(-crate::ERESTART);
        }
        let generation = self.observed.generation();
        let permit = self.watch.admit_write(generation).map_err(watched_errno)?;
        let contexts = self
            .contexts
            .duplicate_write_pair()
            .map_err(context_errno)?;
        contexts.select_data_snapshot(u64::MAX);
        let plan = rustyrbd::ObjectMapRebuild::new(
            &self.observed.observed.head.snap_context().ids,
            u64::MAX - 1,
            self.capabilities.fast_diff,
        )
        .map_err(map_decode_errno)?;
        let map = LoadedObjectMap::filled(self.layout.object_count(), ObjectState::Nonexistent)
            .map_err(map_decode_errno)?;
        let scan = ObjectMapRebuildScan {
            contexts,
            layout: Arc::clone(&self.layout),
            plan,
            map,
            permit,
            generation,
            managed,
            expected_owner,
        };
        self.validate_rebuild_scan(&scan)?;
        Ok(scan)
    }

    /// Recheck the captured epoch and actual map/header ownership between
    /// stages that release the writer mutex for scanning or progress sends.
    pub(crate) fn validate_rebuild_scan(
        &mut self,
        scan: &ObjectMapRebuildScan,
    ) -> Result<(), c_int> {
        scan.check().map_err(rebuild_scan_errno)?;
        self.validate_rebuild_owner(scan.expected_owner)
    }

    pub(crate) fn validate_rebuild_owner(&mut self, expected_owner: u64) -> Result<(), c_int> {
        let managed = self.managed_owner();
        if managed.epoch() != expected_owner || managed.admin_admission() != Ok(true) {
            return Err(-crate::ERESTART);
        }
        self.check_admin_owner()?;
        let owner = self.ownership.mapped.as_mut().ok_or(-crate::ERESTART)?;
        let status = owner
            .leases
            .map_access
            .check_retained_owner(&self.watch, &mut owner.leases.header_lease);
        if status == 0 { Ok(()) } else { Err(status) }
    }

    /// Resize before enumeration. A shrink with live tail states enters a
    /// staged trim so the caller can deliver progress without holding a mutex.
    pub(crate) fn prepare_rebuild_geometry(
        &mut self,
        scan: &ObjectMapRebuildScan,
    ) -> Result<Option<std::ops::Range<u64>>, c_int> {
        self.validate_rebuild_scan(scan)?;
        let count = self.layout.object_count();
        let previous = self
            .ownership
            .mapped
            .as_ref()
            .ok_or(-libc::EINVAL)?
            .map
            .object_count();
        if previous == count {
            return Ok(None);
        }
        self.map_refresh_required = true;
        let status = self.resize_map(count, MapResize::Rebuild);
        if status == 0 {
            self.map_refresh_required = false;
            return Ok(None);
        }
        if status != -libc::ESTALE || previous <= count {
            return Err(status);
        }
        self.validate_rebuild_scan(scan)?;
        let owner = self.ownership.mapped.as_mut().ok_or(-libc::EINVAL)?;
        let status = owner.update(
            &self.watch,
            count..previous,
            ObjectState::Pending,
            Some(ObjectState::Exists),
        );
        if status != 0 {
            return Err(status);
        }
        for number in count..previous {
            if matches!(
                owner.map.state(number),
                Some(ObjectState::Exists | ObjectState::ExistsClean)
            ) {
                owner
                    .map
                    .note_confirmed_state(number, ObjectState::Pending)
                    .map_err(map_decode_errno)?;
            }
        }
        Ok(Some(count..previous))
    }

    pub(crate) fn trim_rebuild_object(
        &mut self,
        scan: &ObjectMapRebuildScan,
        number: u64,
    ) -> Result<(), c_int> {
        self.validate_rebuild_scan(scan)?;
        let owner = self.ownership.mapped.as_mut().ok_or(-libc::EINVAL)?;
        owner.check_authority(&self.watch)?;
        if owner.leases.map_access.shortcuts_valid()
            && owner.map.state(number) == Some(ObjectState::Nonexistent)
        {
            return Ok(());
        }
        let mut name = Vec::new();
        self.layout.write_object_name(number, &mut name);
        let object = CString::new(name).map_err(|_| -libc::EIO)?;
        let status = self.lane.mutate_object(
            &scan.permit,
            &object,
            self.observed.observed.head.snap_context(),
            SparseMutation::Remove,
            0,
            self.layout.object_size(),
        );
        if status == 0 { Ok(()) } else { Err(status) }
    }

    pub(crate) fn finish_rebuild_trim(
        &mut self,
        scan: &ObjectMapRebuildScan,
        range: std::ops::Range<u64>,
    ) -> Result<(), c_int> {
        self.validate_rebuild_scan(scan)?;
        let owner = self.ownership.mapped.as_mut().ok_or(-libc::EINVAL)?;
        let status = owner.update(
            &self.watch,
            range.clone(),
            ObjectState::Nonexistent,
            Some(ObjectState::Pending),
        );
        if status != 0 {
            return Err(status);
        }
        for number in range.clone() {
            if owner.map.state(number) == Some(ObjectState::Pending) {
                owner
                    .map
                    .note_confirmed_state(number, ObjectState::Nonexistent)
                    .map_err(map_decode_errno)?;
            }
        }
        owner.check_authority(&self.watch)?;
        let layout = Arc::clone(&self.layout);
        for (number, tail) in rebuild_partial_tail(&layout) {
            // An absent child remains a hole: HEAD overlap already ends at the
            // current size, and every snapshot retains its own parent overlap.
            // Existing child prefixes stay unchanged; SnapContext COW preserves
            // the complete pre-truncate snapshot versions.
            if self.probe_object(number)? {
                self.prepare_owned_default_object(number)?;
                let mut name = Vec::new();
                self.layout.write_object_name(number, &mut name);
                let object = CString::new(name).map_err(|_| -libc::EIO)?;
                let status = self.lane.truncate_object(
                    &scan.permit,
                    &object,
                    self.observed.observed.head.snap_context(),
                    tail,
                );
                if status != 0 {
                    return Err(status);
                }
                self.finish_default_object(number)?;
            }
        }
        let status = self.resize_map(self.layout.object_count(), MapResize::Rebuild);
        if status != 0 {
            return Err(status);
        }
        self.map_refresh_required = false;
        Ok(())
    }

    /// Save a completed scan, then clear invalid flags in a separate header
    /// mutation. No flag-clear or successful publication follows a scan/save
    /// failure. The operation's serial activity ticket remains held throughout.
    pub(crate) fn commit_object_map_rebuild(
        &mut self,
        scan: ObjectMapRebuildScan,
    ) -> Result<CommittedUpdate, c_int> {
        self.validate_rebuild_scan(&scan)?;
        // The caller retains its serial write ticket through publication, so
        // DATA writes cannot repopulate an object during this scan. Cached
        // conservative EXISTS states are not allocation evidence.
        let encoded = scan.map.encode().map_err(map_decode_errno)?;
        self.validate_rebuild_scan(&scan)?;
        self.map_refresh_required = true;
        let status = {
            let owner = self.ownership.mapped.as_mut().ok_or(-libc::EINVAL)?;
            owner.leases.map_access.restore_snapshot_map(
                &self.watch,
                &mut owner.leases.header_lease,
                &encoded,
            )
        };
        if status != 0 {
            return Err(status);
        }
        self.validate_rebuild_scan(&scan)?;
        let mut flags = [0; 24];
        flags[8..16].copy_from_slice(&3u64.to_le_bytes());
        flags[16..].copy_from_slice(&(u64::MAX - 1).to_le_bytes());
        self.validate_rebuild_scan(&scan)?;
        let status = self.mutate_header(c"set_flags", &flags);
        if status != 0 {
            return Err(status);
        }
        let owner = self.ownership.mapped.as_mut().ok_or(-libc::EINVAL)?;
        owner.map = scan.map;
        self.map_refresh_required = false;
        // Only the completed authoritative scan/save and durable flag clear
        // validate the cache again. A later observed invalidation wins.
        self.ownership
            .mapped
            .as_mut()
            .ok_or(-libc::EINVAL)?
            .leases
            .map_access
            .rebuilt();
        drop(scan.permit);
        Ok(CommittedUpdate {
            mutation_status: 0,
            refresh_status: self.refresh_observed().map_or_else(|status| status, |()| 0),
        })
    }

    /// Probe one data object for existence: `true` when present, `false` when
    /// sparse, or a negative errno on failure.
    fn probe_object(&self, object_number: u64) -> Result<bool, c_int> {
        let mut name = Vec::new();
        self.layout.write_object_name(object_number, &mut name);
        let name = CString::new(name).map_err(|_| -libc::EIO)?;
        let status = unsafe { self.contexts.data_object_exists(&name) };
        Ok(match status {
            0 => true,
            status if status == -libc::ENOENT => false,
            other => return Err(other),
        })
    }

    fn prepare_sparsify(
        &mut self,
        sparse_size: u64,
        accepted_owner: Option<u64>,
    ) -> Result<SparsifyPlan, c_int> {
        let status = validate_sparse_size(sparse_size, self.layout.object_size());
        if status != 0 {
            return Err(status);
        }
        if let Some(epoch) = accepted_owner
            && (self.managed_owner().epoch() != epoch
                || self.managed_owner().admin_admission() != Ok(true))
        {
            return Err(-crate::ERESTART);
        }
        self.refresh()?;
        if self.operations_disabled() {
            return Err(-libc::EROFS);
        }
        if let Some(epoch) = accepted_owner {
            if self.managed_owner().epoch() != epoch
                || self.managed_owner().admin_admission() != Ok(true)
            {
                return Err(-crate::ERESTART);
            }
            self.check_admin_owner()?;
        } else {
            self.ensure_owner()?;
        }
        let object_count = self.layout.object_count();
        let generation = self.observed.generation();
        let owner_epoch = accepted_owner.or_else(|| {
            self.capabilities
                .exclusive_lock
                .then(|| self.managed_owner().epoch())
        });
        let permit = match self.watch.admit_write(self.observed.generation()) {
            Ok(permit) => permit,
            Err(error) => return Err(watched_errno(error)),
        };
        Ok(SparsifyPlan {
            sparse_size,
            object_count,
            generation,
            owner_epoch,
            permit,
        })
    }

    fn sparsify_object(&mut self, plan: &SparsifyPlan, object_number: u64) -> Result<(), c_int> {
        self.validate_retained_admin(&plan.permit, plan.generation, plan.owner_epoch)?;
        let skip = self.ownership.mapped.as_ref().is_some_and(|owner| {
            owner.leases.map_access.shortcuts_valid()
                && owner.map.state(object_number) == Some(ObjectState::Nonexistent)
        });
        if skip {
            return Ok(());
        }
        let mut object_name = Vec::new();
        self.layout
            .write_object_name(object_number, &mut object_name);
        let object = CString::new(object_name).map_err(|_| -libc::EIO)?;
        let remove_empty = !self.object_inherits(object_number);
        let mut status = self.lane.sparsify_object(
            &plan.permit,
            &object,
            self.observed.observed.head.snap_context(),
            plan.sparse_size,
            remove_empty,
        );
        let mut probe_map = remove_empty && self.object_map_available();
        if status == -libc::EOPNOTSUPP {
            match self.sparsify_fallback(
                &plan.permit,
                &object,
                object_number,
                plan.sparse_size,
                remove_empty,
            ) {
                Ok(removal) => {
                    status = 0;
                    probe_map &= removal
                        || self.ownership.mapped.as_ref().is_some_and(|owner| {
                            owner.map.state(object_number) == Some(ObjectState::Pending)
                        });
                }
                Err(fallback_status) => status = fallback_status,
            }
        }
        if status == 0 && probe_map {
            self.pend_default_remove(object_number)?;
            match self.probe_object(object_number)? {
                false => self.finish_default_remove(object_number)?,
                true => self.finish_default_object(object_number)?,
            }
        } else if status != 0 && status != -libc::ENOENT {
            return Err(status);
        }
        Ok(())
    }

    fn commit_sparsify_with_owner(
        writer: &std::sync::Mutex<Self>,
        sparse_size: u64,
        accepted_owner: Option<u64>,
        mut progress: impl FnMut(u64, u64) -> c_int,
    ) -> Result<CommittedUpdate, c_int> {
        let plan = {
            let mut current = writer.lock().unwrap_or_else(|p| p.into_inner());
            current.prepare_sparsify(sparse_size, accepted_owner)?
        };
        for object_number in 0..plan.object_count {
            {
                let mut current = writer.lock().unwrap_or_else(|p| p.into_inner());
                current.sparsify_object(&plan, object_number)?;
            }
            let callback_status = progress(object_number, plan.object_count);
            if callback_status < 0 {
                return Err(callback_status);
            }
        }
        let mut current = writer.lock().unwrap_or_else(|p| p.into_inner());
        current.validate_retained_admin(&plan.permit, plan.generation, plan.owner_epoch)?;
        drop(plan);
        Ok(CommittedUpdate {
            mutation_status: 0,
            refresh_status: 0,
        })
    }

    /// Sparsify locally while releasing the writer mutex around application
    /// progress callbacks so same-image reads can reenter safely.
    pub(crate) fn commit_sparsify(
        writer: &std::sync::Mutex<Self>,
        sparse_size: u64,
        progress: impl FnMut(u64, u64) -> c_int,
    ) -> Result<CommittedUpdate, c_int> {
        Self::commit_sparsify_with_owner(writer, sparse_size, None, progress)
    }

    /// Execute a forwarded sparsify request under the accepted owner epoch.
    pub(crate) fn commit_forwarded_sparsify(
        writer: &std::sync::Mutex<Self>,
        sparse_size: u64,
        epoch: u64,
        progress: impl FnMut(u64, u64) -> c_int,
    ) -> Result<CommittedUpdate, c_int> {
        Self::commit_sparsify_with_owner(writer, sparse_size, Some(epoch), progress)
    }

    /// Older/missing classes use an atomic zero-tail compare. True means
    /// removal may have occurred and conditional map bookkeeping must finish.
    fn sparsify_fallback(
        &mut self,
        permit: &WritePermit,
        object: &std::ffi::CStr,
        number: u64,
        sparse_size: u64,
        remove_empty: bool,
    ) -> Result<bool, c_int> {
        let size = self.layout.object_size() as usize;
        let mut data = Vec::new();
        if data.try_reserve_exact(size).is_err() {
            return Err(-libc::ENOMEM);
        }
        data.resize(size, 0);
        loop {
            data.fill(0);
            let read = unsafe {
                self.contexts
                    .read_data_object(object.as_ptr(), data.as_mut_ptr().cast(), size, 0)
            };
            if read == -libc::ENOENT {
                return Ok(false);
            }
            if read < 0 || read as usize > size {
                return Err(if read < 0 { read } else { -libc::EIO });
            }
            let Some(end) = sparsify_tail_start(&data[..read as usize], sparse_size as usize)
            else {
                return Ok(false);
            };
            if read == 0 && !remove_empty {
                return Ok(false);
            }
            if end == 0
                && remove_empty
                && let Err(status) = self.pend_default_remove(number)
            {
                return Err(status);
            }
            // Compare through the FULL object boundary, including beyond a
            // short read, so a concurrent in-bounds extension is protected.
            match self.lane.compare_and_trim_object(
                permit,
                object,
                self.observed.observed.head.snap_context(),
                &data[end..],
                end as u64,
                remove_empty,
            ) {
                CompareWriteOutcome::Written => return Ok(end == 0 && remove_empty),
                CompareWriteOutcome::Mismatch(_) => continue,
                CompareWriteOutcome::Failed(status) if status == -libc::ENOENT => return Ok(true),
                CompareWriteOutcome::Failed(status) => return Err(status),
            }
        }
    }

    fn snapshot_by_id(&mut self, image_id: &[u8], id: u64) -> Result<SnapshotInfo, c_int> {
        if self.snapshot_wire() == SnapshotWire::Legacy {
            return self
                .legacy_snapshot(|entry| entry.id == id)?
                .ok_or(-libc::ENOENT);
        }
        loop {
            if !self.observed.observed.head.snap_context().ids.contains(&id) {
                return Err(-libc::ENOENT);
            }
            let entry = self
                .contexts
                .observe_snapshot_info_allocated(image_id, id)
                .map_err(read_errno)?;
            if entry.user_version == self.observed.observed.head.user_version() {
                return Ok(entry.value);
            }
            // Class lock mutations can advance the header version without a
            // HeaderUpdate. A positively observed version change invalidates
            // this metadata cohort even when the watch generation is unchanged.
            self.refresh_observed()?;
        }
    }

    /// One format-1 snapshot record lookup. A v1 head has no per-ID snapshot
    /// records: the names and sizes come from the header's `snap_list`
    /// (cls_rbd.md B.9b), read through the one legacy head observation.
    fn legacy_snapshot(
        &mut self,
        matches: impl Fn(&SnapshotInfo) -> bool,
    ) -> Result<Option<SnapshotInfo>, c_int> {
        let name = self.observed.observed.image_id.clone();
        let legacy = self
            .contexts
            .observe_legacy_head(&name)
            .map_err(crate::image_api::legacy_errno)?;
        Ok(legacy.snapshots.into_iter().find(|entry| matches(entry)))
    }

    /// Reobserve every namespace, retaining a coherent header version fence.
    /// An absent namespace is distinct from a failed refresh/read.
    pub(crate) fn snapshot_in_namespace(
        &mut self,
        namespace: &SnapshotNamespace,
    ) -> Result<Option<SnapshotInfo>, c_int> {
        let image_id = self.observed.observed.image_id.clone();
        self.find_snapshot(&image_id, |entry| &entry.namespace == namespace)
    }

    fn find_snapshot(
        &mut self,
        image_id: &[u8],
        matches: impl Fn(&SnapshotInfo) -> bool,
    ) -> Result<Option<SnapshotInfo>, c_int> {
        if self.snapshot_wire() == SnapshotWire::Legacy {
            return self.legacy_snapshot(matches);
        }
        self.refresh()?;
        'observe: loop {
            for id in &self.observed.observed.head.snap_context().ids {
                let entry = self
                    .contexts
                    .observe_snapshot_info_allocated(image_id, *id)
                    .map_err(read_errno)?;
                if entry.user_version != self.observed.observed.head.user_version() {
                    // Discard the mixed cohort and observe the actual version;
                    // no mutation or snapshot result has been published yet.
                    self.refresh_observed()?;
                    continue 'observe;
                }
                if matches(&entry.value) {
                    return Ok(Some(entry.value));
                }
            }
            return Ok(None);
        }
    }

    fn named_snapshot(&mut self, image_id: &[u8], name: &[u8]) -> Result<SnapshotInfo, c_int> {
        self.find_snapshot(image_id, |entry| {
            entry.namespace == SnapshotNamespace::User && entry.name == name
        })?
        .ok_or(-libc::ENOENT)
    }

    fn protection_status(&mut self, image_id: &[u8], id: u64) -> Result<u8, c_int> {
        let reply = self
            .contexts
            .read_header_class(image_id, c"get_protection_status", &id.to_le_bytes())
            .map_err(read_errno)?;
        match reply.as_slice() {
            [value @ 0..=2] => Ok(*value),
            _ => Err(-libc::EIO),
        }
    }

    fn set_protection_status(&mut self, _image_id: &[u8], id: u64, status: u8) -> c_int {
        let mut input = Vec::with_capacity(9);
        input.extend_from_slice(&id.to_le_bytes());
        input.push(status);
        self.mutate_header(c"set_protection_status", &input)
    }

    /// Rename one user snapshot while holding the watched header write lane.
    pub(crate) fn commit_rename_snapshot(
        &mut self,
        source: &[u8],
        destination: &[u8],
    ) -> Result<CommittedUpdate, c_int> {
        self.refresh()?;
        if self.operations_disabled() {
            return Err(-libc::EROFS);
        }
        self.ensure_owner()?;
        let permit = match self.watch.admit_write(self.observed.generation()) {
            Ok(permit) => permit,
            Err(error) => return Err(watched_errno(error)),
        };
        let image_id = self.observed.observed.image_id.clone();
        let id = self.named_snapshot(&image_id, source)?.id;
        self.begin_journal_op(|operation_id| JournalEvent::SnapshotRename {
            operation_id,
            destination_name: destination,
            snapshot_id: id,
            source_name: source,
        })?;
        let result = self.finish_rename_snapshot(id, destination, permit, None);
        self.finish_journal_op(result.as_ref().map_or_else(|errno| *errno, |_| 0));
        result
    }

    /// Execute a forwarded image rename under its accepted owner epoch.
    pub(crate) fn commit_forwarded_image_rename(
        &mut self,
        destination: &[u8],
        epoch: u64,
    ) -> c_int {
        let permit = match self.admit_forwarded_snapshot_metadata(epoch) {
            Ok(permit) => permit,
            Err(status) => return status,
        };
        if let Err(status) = self.begin_journal_op(|id| JournalEvent::ImageRename {
            operation_id: id,
            new_name: destination,
        }) {
            return status;
        }
        let status = self.commit_image_rename_with_permit(destination, permit, Some(epoch));
        self.finish_journal_op(status);
        status
    }

    /// Execute a locally selected rename after establishing its write fence.
    pub(crate) fn commit_local_image_rename(&mut self, destination: &[u8]) -> c_int {
        let result = (|| {
            self.refresh()?;
            if self.operations_disabled() {
                return Err(-libc::EROFS);
            }
            self.ensure_owner()?;
            let generation = self.observed.generation();
            let permit = self.watch.admit_write(generation).map_err(watched_errno)?;
            let epoch = self
                .capabilities
                .exclusive_lock
                .then(|| self.managed_owner().epoch());
            self.validate_retained_admin(&permit, generation, epoch)?;
            Ok((permit, epoch))
        })();
        let (permit, epoch) = match result {
            Ok(value) => value,
            Err(status) => return status,
        };
        if let Err(status) = self.begin_journal_op(|id| JournalEvent::ImageRename {
            operation_id: id,
            new_name: destination,
        }) {
            return status;
        }
        let status = self.commit_image_rename_with_permit(destination, permit, epoch);
        self.finish_journal_op(status);
        status
    }

    fn commit_image_rename_with_permit(
        &mut self,
        destination: &[u8],
        permit: WritePermit,
        epoch: Option<u64>,
    ) -> c_int {
        let generation = self.observed.generation();
        let image_id = self.observed.observed.image_id.clone();
        let mut contexts = match self.contexts.duplicate_metadata_pair() {
            Ok(contexts) => contexts,
            Err(error) => return crate::image_api::context_errno(error),
        };
        let result = (|| -> Result<(), c_int> {
            let source = contexts
                .observe_image_name(&image_id)
                .map_err(read_errno)?
                .value;
            self.renamed_image_name = Some(source.clone());
            let source_name = std::ffi::CString::new(source.as_slice()).map_err(|_| -libc::EIO)?;
            let destination_name =
                std::ffi::CString::new(destination).map_err(|_| -libc::EINVAL)?;
            let source_object = std::ffi::CString::new([b"rbd_id.".as_slice(), &source].concat())
                .map_err(|_| -libc::EIO)?;
            let destination_object =
                std::ffi::CString::new([b"rbd_id.".as_slice(), destination].concat())
                    .map_err(|_| -libc::EINVAL)?;
            let data = contexts.read_pool_object(&source_object)?.ok_or_else(|| {
                if source == destination {
                    -libc::EEXIST
                } else {
                    -libc::ENOENT
                }
            })?;
            self.validate_retained_admin(&permit, generation, epoch)?;
            let status = contexts.exclusive_write_full_pool_object(&destination_object, &data);
            if status != 0 {
                return Err(status);
            }
            self.validate_retained_admin(&permit, generation, epoch)?;
            let status =
                contexts.rename_image_directory_entry(&source_name, &destination_name, &image_id);
            if status != 0 {
                return Err(status);
            }
            self.renamed_image_name = Some(destination.to_vec());
            self.validate_retained_admin(&permit, generation, epoch)?;
            let status = contexts.remove_image_object(&source_object, false);
            if status != 0 {
                return Err(status);
            }
            Ok(())
        })();
        result.map_or_else(|status| status, |()| 0)
    }

    pub(crate) fn renamed_image_name(&self) -> Option<&[u8]> {
        self.renamed_image_name.as_deref()
    }

    /// Execute a forwarded stable-ID rename under its accepted owner epoch.
    pub(crate) fn commit_forwarded_rename_snapshot(
        &mut self,
        id: u64,
        destination: &[u8],
        epoch: u64,
    ) -> Result<CommittedUpdate, c_int> {
        let permit = self.admit_forwarded_snapshot_metadata(epoch)?;
        let image_id = self.observed.observed.image_id.clone();
        let source_name = self.snapshot_by_id(&image_id, id)?.name;
        self.begin_journal_op(|operation_id| JournalEvent::SnapshotRename {
            operation_id,
            destination_name: destination,
            snapshot_id: id,
            source_name: source_name.as_slice(),
        })?;
        let result = self.finish_rename_snapshot(id, destination, permit, Some(epoch));
        self.finish_journal_op(result.as_ref().map_or_else(|errno| *errno, |_| 0));
        result
    }

    fn finish_rename_snapshot(
        &mut self,
        id: u64,
        destination: &[u8],
        permit: WritePermit,
        epoch: Option<u64>,
    ) -> Result<CommittedUpdate, c_int> {
        let generation = self.observed.generation();
        let length = u32::try_from(destination.len()).map_err(|_| -libc::E2BIG)?;
        let mut input = Vec::with_capacity(8 + 4 + destination.len());
        input.extend_from_slice(&id.to_le_bytes());
        input.extend_from_slice(&length.to_le_bytes());
        input.extend_from_slice(destination);
        self.validate_retained_admin(&permit, generation, epoch)?;
        // Both formats take `u64 id, string dst`; only the method name and the
        // header object differ (`snap_rename` on `<name>.rbd` for format 1,
        // `snapshot_rename` on `rbd_header.<id>` for format 2).
        let status = match self.snapshot_wire() {
            SnapshotWire::Legacy => self.mutate_legacy_header(c"snap_rename", &input),
            SnapshotWire::V2 => self.mutate_header(c"snapshot_rename", &input),
        };
        drop(permit);
        if status != 0 {
            return Err(status);
        }
        Ok(CommittedUpdate {
            mutation_status: 0,
            refresh_status: self.refresh_observed().map_or_else(|status| status, |()| 0),
        })
    }

    /// Admit forwarded snapshot metadata without acquiring a replacement owner.
    fn admit_forwarded_snapshot_metadata(&mut self, epoch: u64) -> Result<WritePermit, c_int> {
        let managed = self.managed_owner();
        if managed.epoch() != epoch || managed.admin_admission() != Ok(true) {
            return Err(-crate::ERESTART);
        }
        self.refresh()?;
        self.check_admin_owner()?;
        if self.operations_disabled() {
            return Err(-libc::EROFS);
        }
        let generation = self.observed.generation();
        let permit = self.watch.admit_write(generation).map_err(watched_errno)?;
        self.validate_retained_admin(&permit, generation, Some(epoch))?;
        Ok(permit)
    }

    /// Execute forwarded protection using the request's namespace and name.
    pub(crate) fn commit_forwarded_protect_snapshot(
        &mut self,
        name: &[u8],
        namespace: &SnapshotNamespace,
        protect: bool,
        epoch: u64,
    ) -> Result<CommittedUpdate, c_int> {
        let permit = self.admit_forwarded_snapshot_metadata(epoch)?;
        let image_id = self.observed.observed.image_id.clone();
        let entry = self
            .find_snapshot(&image_id, |entry| {
                snapshot_name_namespace_eq(&entry.namespace, namespace) && entry.name == name
            })?
            .ok_or(-libc::ENOENT)?;
        let kind = if protect {
            JournalEventKind::Protect
        } else {
            JournalEventKind::Unprotect
        };
        self.begin_journal_op(|operation_id| JournalEvent::Snapshot {
            kind,
            operation_id,
            name,
            namespace: namespace.clone(),
        })?;
        let result = self.finish_protect_snapshot(entry.id, protect, permit, Some(epoch));
        self.finish_journal_op(result.as_ref().map_or_else(|errno| *errno, |_| 0));
        result
    }

    /// Change protection of one user snapshot on a watched flat image.
    pub(crate) fn commit_protect_snapshot(
        &mut self,
        name: &[u8],
        protect: bool,
    ) -> Result<CommittedUpdate, c_int> {
        // Public protect tests the cached feature before refresh/name lookup;
        // forwarded execution deliberately checks target/status first.
        if protect && self.observed.observed.head.header().features & FEATURE_LAYERING == 0 {
            return Err(-libc::ENOSYS);
        }
        self.refresh()?;
        let image_id = self.observed.observed.image_id.clone();
        let entry = self.named_snapshot(&image_id, name)?;
        // Public name and protection preflight precede the execute helper's
        // operations-disabled check; forwarded execution has its own ordering.
        let current = self.protection_status(&image_id, entry.id)?;
        protection_change_preflight(current, protect)?;
        self.commit_protect_snapshot_by_id(entry.id, protect)
    }

    /// Change protection of one user snapshot selected by its stable ID.
    pub(crate) fn commit_protect_snapshot_by_id(
        &mut self,
        id: u64,
        protect: bool,
    ) -> Result<CommittedUpdate, c_int> {
        self.refresh()?;
        if self.operations_disabled() {
            return Err(-libc::EROFS);
        }
        self.ensure_owner()?;
        let permit = match self.watch.admit_write(self.observed.generation()) {
            Ok(permit) => permit,
            Err(error) => return Err(watched_errno(error)),
        };
        let image_id = self.observed.observed.image_id.clone();
        let entry = self.snapshot_by_id(&image_id, id)?;
        let name = entry.name.clone();
        let namespace = entry.namespace.clone();
        let kind = if protect {
            JournalEventKind::Protect
        } else {
            JournalEventKind::Unprotect
        };
        self.begin_journal_op(|operation_id| JournalEvent::Snapshot {
            kind,
            operation_id,
            name: &name,
            namespace: namespace.clone(),
        })?;
        let result = self.finish_protect_snapshot(id, protect, permit, None);
        self.finish_journal_op(result.as_ref().map_or_else(|errno| *errno, |_| 0));
        result
    }

    fn finish_protect_snapshot(
        &mut self,
        id: u64,
        protect: bool,
        permit: WritePermit,
        epoch: Option<u64>,
    ) -> Result<CommittedUpdate, c_int> {
        let generation = self.observed.generation();
        let image_id = self.observed.observed.image_id.clone();
        let entry = self.snapshot_by_id(&image_id, id)?;
        let set_status = |this: &mut Self, image_id: &[u8], id, status| {
            if let Err(error) = this.validate_retained_admin(&permit, generation, epoch) {
                return error;
            }
            this.set_protection_status(image_id, id, status)
        };
        self.validate_retained_admin(&permit, generation, epoch)?;
        let current = self.protection_status(&image_id, entry.id)?;
        protection_change_preflight(current, protect)?;
        if self.observed.observed.head.header().features & FEATURE_LAYERING == 0 {
            return Err(-libc::ENOSYS);
        }
        if !protect {
            // The pinned reference marks the snapshot as unprotecting before
            // it scans for children, so no new child can attach between the
            // scan and the final state. The scan covers only the v1
            // `rbd_children` objects (every base-tier pool, skipping cache
            // tiers and pools that answer -ENOENT); stock never reads the v2
            // child count, so a v2 clone does not block unprotect.
            let transient = set_status(self, &image_id, entry.id, 1);
            if transient != 0 {
                return Err(transient);
            }
            let children = match self.contexts.has_v1_clone_children(&image_id, entry.id) {
                Ok(has_children) => has_children,
                Err(error) => {
                    let status = read_errno(error);
                    let rollback = set_status(self, &image_id, entry.id, 2);
                    if rollback != 0 {
                        diag!(
                            "WARNING SNAPSHOT PROTECTION ROLLBACK image={} id={} status={rollback}",
                            String::from_utf8_lossy(&image_id),
                            entry.id
                        );
                    }
                    return Err(status);
                }
            };
            if children {
                let rollback = set_status(self, &image_id, entry.id, 2);
                if rollback != 0 {
                    diag!(
                        "WARNING SNAPSHOT PROTECTION ROLLBACK image={} id={} status={rollback}",
                        String::from_utf8_lossy(&image_id),
                        entry.id
                    );
                }
                return Err(-libc::EBUSY);
            }
        }
        let status = if protect {
            set_status(self, &image_id, entry.id, 2)
        } else {
            let final_status = set_status(self, &image_id, entry.id, 0);
            if final_status != 0 {
                let rollback = set_status(self, &image_id, entry.id, 2);
                if rollback != 0 {
                    diag!(
                        "WARNING SNAPSHOT PROTECTION ROLLBACK image={} id={} status={rollback}",
                        String::from_utf8_lossy(&image_id),
                        entry.id
                    );
                }
                return Err(final_status);
            }
            0
        };
        if status != 0 {
            return Err(status);
        }
        drop(permit);
        Ok(CommittedUpdate {
            mutation_status: 0,
            refresh_status: self.refresh_observed().map_or_else(|status| status, |()| 0),
        })
    }

    /// Allocate a data-pool snapshot and publish its user record on the
    /// watched header. A rejected header write releases the allocated ID.
    ///
    /// The header keeps a monotonically increasing snapshot sequence and
    /// rejects an id that lost the race against a concurrent creation. The
    /// pinned reference publishes the snapshot again with a freshly allocated
    /// id in that case. Every attempt allocates a strictly larger id, so the
    /// retry ends as soon as one attempt wins the race.
    pub(crate) fn commit_create_snapshot(&mut self, name: &[u8]) -> Result<CommittedUpdate, c_int> {
        self.commit_create_snapshot_in_namespace(name, &SnapshotNamespace::User)
    }

    /// Resize and publish one migration metadata stage. The caller owns this
    /// writer serially and closes it before installing the migration record.
    pub(crate) fn stage_migration_resize(&mut self, size: u64) -> Result<(), c_int> {
        let update = self.commit_resize(size, true, |_, _| 0)?;
        let image_id = self.image_id().to_vec();
        let status = update.finish(|| self.contexts.notify_image_update(&image_id));
        if status == 0 { Ok(()) } else { Err(status) }
    }

    /// Create one source-history snapshot and return its destination ID.
    pub(crate) fn stage_migration_snapshot(&mut self, name: &[u8]) -> Result<u64, c_int> {
        let (update, id) = self.commit_create_snapshot_with_id(name, &SnapshotNamespace::User)?;
        let image_id = self.image_id().to_vec();
        let status = update.finish(|| self.contexts.notify_image_update(&image_id));
        if status != 0 {
            return Err(status);
        }
        Ok(id)
    }

    /// Set the HEAD parent overlap for the next snapshot stage. The parent
    /// identity is image-wide; the overlap is revision-specific (spec "Parent
    /// and overlap mapping"), so an existing parent key is re-attached.
    pub(crate) fn stage_parent_overlap(
        &mut self,
        parent: &rustyrbd::ParentSpec,
        overlap: u64,
    ) -> Result<(), c_int> {
        self.refresh()?;
        let image_id = self.image_id().to_vec();
        let status = crate::clone_copy_api::attach_parent_spec(
            &mut self.contexts,
            &image_id,
            parent,
            overlap,
            true,
        );
        if status == 0 { Ok(()) } else { Err(status) }
    }

    /// Run the same durable snapshot/map/SnapContext mutation for an explicit
    /// namespace. Group coordination retains its separate all-member fence.
    pub(crate) fn commit_create_snapshot_in_namespace(
        &mut self,
        name: &[u8],
        namespace: &SnapshotNamespace,
    ) -> Result<CommittedUpdate, c_int> {
        self.commit_create_snapshot_with_id(name, namespace)
            .map(|(update, _)| update)
    }

    /// Return the allocator's committed ID without a fallible post-commit
    /// metadata lookup. The caller must still finish the update notification.
    pub(crate) fn commit_create_snapshot_with_id(
        &mut self,
        name: &[u8],
        namespace: &SnapshotNamespace,
    ) -> Result<(CommittedUpdate, u64), c_int> {
        self.commit_create_snapshot_on_owner(name, namespace, None, false)
    }

    /// Preflight and quiesce sender configuration for an accepted owner request.
    /// The caller must release the writer mutex before invoking subscribers.
    pub(crate) fn prepare_forwarded_snapshot_create(
        &mut self,
        name: &[u8],
        namespace: &SnapshotNamespace,
        epoch: u64,
        skip_quiesce: bool,
    ) -> Result<Option<crate::rados_context::QuiesceRequestTransport>, c_int> {
        self.preflight_snapshot_create(name, namespace, Some(epoch))?;
        if skip_quiesce {
            Ok(None)
        } else {
            let sender = self.group_quiesce_request_transport()?;
            self.validate_snapshot_create_owner(Some(epoch), true)?;
            Ok(Some(sender))
        }
    }

    /// Execute on already-held authority after quiesce and serial admission.
    pub(crate) fn commit_forwarded_snapshot_create(
        &mut self,
        name: &[u8],
        namespace: &SnapshotNamespace,
        epoch: u64,
        skip_object_map: bool,
    ) -> Result<CommittedUpdate, c_int> {
        self.commit_create_snapshot_on_owner(name, namespace, Some(epoch), skip_object_map)
            .map(|(update, _)| update)
    }

    fn validate_snapshot_create_owner(
        &mut self,
        epoch: Option<u64>,
        forwarded: bool,
    ) -> Result<(), c_int> {
        if let Some(epoch) = epoch
            && (self.managed_owner().epoch() != epoch
                || (forwarded && self.managed_owner().admin_admission() != Ok(true)))
        {
            return Err(-crate::ERESTART);
        }
        if self.capabilities.exclusive_lock {
            self.check_admin_owner()?;
        }
        if let Some(owner) = &mut self.ownership.mapped {
            let status = owner
                .leases
                .map_access
                .check_retained_owner(&self.watch, &mut owner.leases.header_lease);
            if status != 0 {
                return Err(status);
            }
        }
        Ok(())
    }

    fn preflight_snapshot_create(
        &mut self,
        name: &[u8],
        namespace: &SnapshotNamespace,
        accepted_owner: Option<u64>,
    ) -> Result<(), c_int> {
        if accepted_owner.is_some() {
            self.validate_snapshot_create_owner(accepted_owner, true)?;
        } else if name.is_empty() {
            return Err(-libc::EINVAL);
        }
        self.refresh()?;
        if self.operations_disabled() {
            return Err(-libc::EROFS);
        }
        let image_id = self.image_id().to_vec();
        if self
            .find_snapshot(&image_id, |entry| {
                snapshot_name_namespace_eq(&entry.namespace, namespace) && entry.name == name
            })?
            .is_some()
        {
            return Err(-libc::EEXIST);
        }
        if accepted_owner.is_none() {
            self.ensure_owner()?;
        }
        self.validate_snapshot_create_owner(accepted_owner, accepted_owner.is_some())
    }

    fn commit_create_snapshot_on_owner(
        &mut self,
        name: &[u8],
        namespace: &SnapshotNamespace,
        accepted_owner: Option<u64>,
        skip_object_map: bool,
    ) -> Result<(CommittedUpdate, u64), c_int> {
        if matches!(namespace, SnapshotNamespace::Mirror { .. })
            && self.purpose != WritePurpose::MirrorSnapshotMetadata
        {
            // A mirror state transition may set NON_PRIMARY before creation.
            // Admit only this metadata transaction, while its caller holds the
            // writer mutex. Restore ordinary DATA admission on every outcome.
            // Peer requests are not blocked here: only demote and the promote
            // snapshot steps block them, with status 0 (their callers).
            let purpose = self.purpose;
            self.purpose = WritePurpose::MirrorSnapshotMetadata;
            self.require_refresh();
            let result = self.commit_create_snapshot_on_owner(
                name,
                namespace,
                accepted_owner,
                skip_object_map,
            );
            self.purpose = purpose;
            self.require_refresh();
            return result;
        }
        let namespace_event = namespace.clone();
        self.begin_journal_op(|operation_id| JournalEvent::Snapshot {
            kind: JournalEventKind::Create,
            operation_id,
            name,
            namespace: namespace_event,
        })?;
        let result =
            self.commit_create_snapshot_inner(name, namespace, accepted_owner, skip_object_map);
        self.finish_journal_op(result.as_ref().map_or_else(|errno| *errno, |_| 0));
        result
    }

    /// The unjournaled snapshot create: preflight, then the publish loop.
    fn commit_create_snapshot_inner(
        &mut self,
        name: &[u8],
        namespace: &SnapshotNamespace,
        accepted_owner: Option<u64>,
        skip_object_map: bool,
    ) -> Result<(CommittedUpdate, u64), c_int> {
        let length = u32::try_from(name.len()).map_err(|_| -libc::E2BIG)?;
        self.preflight_snapshot_create(name, namespace, accepted_owner)?;
        let epoch = accepted_owner.or_else(|| {
            self.capabilities
                .exclusive_lock
                .then(|| self.managed_owner().epoch())
        });
        loop {
            self.validate_snapshot_create_owner(epoch, accepted_owner.is_some())?;
            match self.publish_snapshot(
                name,
                length,
                namespace,
                epoch,
                accepted_owner.is_some(),
                skip_object_map,
            ) {
                SnapshotPublish::Published(committed, id) => return Ok((committed, id)),
                SnapshotPublish::Failed(status) => return Err(status),
                SnapshotPublish::Stale => self.refresh_observed()?,
            }
        }
    }

    /// Publish one snapshot record on the header and its object-map copy.
    ///
    /// The caller repeats the attempt when the header reports a stale id.
    fn publish_snapshot(
        &mut self,
        name: &[u8],
        length: u32,
        namespace: &SnapshotNamespace,
        epoch: Option<u64>,
        forwarded: bool,
        skip_object_map: bool,
    ) -> SnapshotPublish {
        let generation = self.observed.generation();
        let permit = match self.watch.admit_write(generation) {
            Ok(permit) => permit,
            Err(error) => return SnapshotPublish::Failed(watched_errno(error)),
        };
        let check = |writer: &mut Self| {
            writer.validate_retained_admin(
                &permit,
                generation,
                if forwarded { epoch } else { None },
            )?;
            writer.validate_snapshot_create_owner(epoch, forwarded)
        };
        if let Err(status) = check(self) {
            return SnapshotPublish::Failed(status);
        }
        let image_id = self.observed.observed.image_id.clone();
        let id = match self.contexts.allocate_data_snapshot() {
            Ok(id) => id,
            Err(status) => return SnapshotPublish::Failed(status),
        };
        if let Err(status) = check(self) {
            self.release_snapshot_id(&image_id, id);
            return SnapshotPublish::Failed(status);
        }
        let wire = self.snapshot_wire();
        let status = match wire {
            // Format 1: class `rbd.snap_add` in `string name, u64 id` on
            // `<name>.rbd` (cls_rbd.md B.9b); no namespace, no per-ID record.
            SnapshotWire::Legacy => {
                let mut input = Vec::with_capacity(4 + name.len() + 8);
                input.extend_from_slice(&length.to_le_bytes());
                input.extend_from_slice(name);
                input.extend_from_slice(&id.to_le_bytes());
                self.mutate_legacy_header(c"snap_add", &input)
            }
            SnapshotWire::V2 => {
                let namespace_bytes = match rustyrbd::encode_snapshot_namespace(namespace) {
                    Ok(bytes) => bytes,
                    Err(_) => {
                        self.release_snapshot_id(&image_id, id);
                        return SnapshotPublish::Failed(-libc::EINVAL);
                    }
                };
                let mut input = Vec::with_capacity(4 + name.len() + 8 + namespace_bytes.len());
                input.extend_from_slice(&length.to_le_bytes());
                input.extend_from_slice(name);
                input.extend_from_slice(&id.to_le_bytes());
                input.extend_from_slice(&namespace_bytes);
                self.mutate_header(c"snapshot_add", &input)
            }
        };
        if status == -libc::ESTALE {
            // The header holds a newer snapshot id: this record was not
            // written. A format-2 header owns the released id, so it goes back
            // to the allocator. A format-1 `snap_add` leaves the stale id
            // allocated (stock: "allocate a new ID and retry without releasing
            // the stale one"), so the retry allocates a strictly larger one.
            drop(permit);
            if wire == SnapshotWire::V2 {
                self.release_snapshot_id(&image_id, id);
            }
            return SnapshotPublish::Stale;
        }
        if status != 0 {
            self.release_snapshot_id(&image_id, id);
            return SnapshotPublish::Failed(status);
        }
        let map_result = (|| {
            check(self)?;
            if !self.object_map_available() || skip_object_map {
                return Ok(());
            }
            let copied = self.contexts.create_object_map_snapshot(&image_id, id);
            check(self)?;
            let mut map_status = copied;
            if map_status == 0 && self.capabilities.fast_diff {
                map_status = self
                    .ownership
                    .mapped
                    .as_mut()
                    .map_or(-libc::EINVAL, |owner| {
                        owner
                            .leases
                            .map_access
                            .snapshot_added(&self.watch, &mut owner.leases.header_lease)
                    });
                check(self)?;
                if map_status == 0 {
                    if let Some(owner) = &mut self.ownership.mapped {
                        owner.map.note_snapshot_added();
                    }
                } else {
                    self.map_refresh_required = true;
                }
            }
            if map_status != 0 {
                check(self)?;
                map_status = self.degrade_snapshot_map(id, map_status);
            }
            if map_status == 0 {
                Ok(())
            } else {
                Err(map_status)
            }
        })();
        let publication_result = map_result.and_then(|()| {
            if matches!(namespace, SnapshotNamespace::Mirror { state: 0 | 1, .. }) {
                self.publish_mirror_image_state(&image_id, id, &check)?;
            }
            check(self)
        });
        drop(permit);
        // Header-add already owns the ID. Even a propagated map failure must
        // install its full SnapContext; failed refresh leaves admission dirty.
        let refresh = self.refresh_observed();
        if let Err(status) = publication_result {
            return SnapshotPublish::Failed(status);
        }
        SnapshotPublish::Published(
            CommittedUpdate {
                mutation_status: 0,
                refresh_status: refresh.map_or_else(|status| status, |()| 0),
            },
            id,
        )
    }

    fn degrade_snapshot_map(&mut self, id: u64, original: c_int) -> c_int {
        if original == -libc::ETIMEDOUT {
            // The provider returns no duration with this errno. Do not invent
            // a timeout interval from the unrelated five-second notify limit.
            diag!(
                "WARNING TIMEOUT RBD snapshot map operation exceeded provider deadline (snapshot={id}; duration unavailable)"
            );
            match self
                .contexts
                .rbd_config_bool(c"rbd_invalidate_object_map_on_timeout")
            {
                Ok(false) => return original,
                Ok(true) => {}
                Err(status) if status == -libc::ENOENT => {}
                Err(status) => return status,
            }
        }
        let flags = if self.capabilities.fast_diff {
            3u64
        } else {
            1u64
        };
        let mut input = flags.to_le_bytes().to_vec();
        input.extend_from_slice(&flags.to_le_bytes());
        input.extend_from_slice(&id.to_le_bytes());
        let invalidated = self.mutate_header(c"set_flags", &input);
        if invalidated == 0 {
            diag!(
                "WARNING RBD snapshot map invalidated (snapshot={id}, original_status={original})"
            );
        }
        invalidated
    }

    /// Release one self-managed data-pool snapshot id and report a failure.
    fn release_snapshot_id(&mut self, image_id: &[u8], id: u64) {
        let released = self.contexts.release_data_snapshot(id);
        if released != 0 {
            diag!(
                "WARNING SNAPSHOT CLEANUP image={} id={id} status={released}",
                String::from_utf8_lossy(image_id)
            );
        }
    }

    /// Remove one unprotected user snapshot and retire its data-pool ID.
    pub(crate) fn commit_remove_snapshot(
        writer: &std::sync::Mutex<Self>,
        name: &[u8],
    ) -> Result<CommittedUpdate, c_int> {
        crate::snapshot_remove::remove(writer, crate::snapshot_remove::Target::UserName(name))
    }

    /// Reconcile only registrations whose child pool is actually missing.
    /// A missing child header does not prove a stale registration here.
    fn snapshot_has_live_children(&mut self, image_id: &[u8], id: u64) -> Result<bool, c_int> {
        loop {
            if self.snapshot_by_id(image_id, id)?.child_count == 0 {
                return Ok(false);
            }
            let reply = match self.contexts.read_header_class(
                image_id,
                c"children_list",
                &rustyrbd::children_list_input(id),
            ) {
                Ok(reply) => reply,
                Err(crate::rados_context::ClassReadError::Remote(status))
                    if status == -libc::ENOENT =>
                {
                    return Ok(false);
                }
                Err(error) => return Err(read_errno(error)),
            };
            let children = rustyrbd::decode_children_list_reply(&reply).map_err(|_| -libc::EIO)?;
            let mut detached = false;
            let mut live = false;
            for child in children {
                match self
                    .contexts
                    .for_pool_namespace(child.pool, &child.namespace)
                {
                    Ok(_) => live = true,
                    Err(crate::rados_context::ContextError::Remote(status))
                        if status == -libc::ENOENT =>
                    {
                        let input =
                            rustyrbd::child_link_input(id, &child).map_err(|_| -libc::E2BIG)?;
                        let status = self.mutate_header(c"child_detach", &input);
                        if status != 0 && status != -libc::ENOENT {
                            return Err(status);
                        }
                        detached = true;
                    }
                    Err(error) => return Err(context_errno(error)),
                }
            }
            if !detached {
                return Ok(live);
            }
            // A completed detach, not a timer or retry budget, drives the
            // renewed enumeration and metadata-version observation.
        }
    }

    /// Forwarded removal matches the stored name and full namespace together.
    /// Multiple retained Trash snapshots may share their original user name.
    pub(crate) fn commit_remove_snapshot_named_in_namespace(
        writer: &std::sync::Mutex<Self>,
        name: &[u8],
        namespace: &SnapshotNamespace,
        owner_epoch: u64,
    ) -> Result<CommittedUpdate, c_int> {
        crate::snapshot_remove::remove(
            writer,
            crate::snapshot_remove::Target::Forwarded(name, namespace, owner_epoch),
        )
    }

    pub(crate) fn commit_remove_snapshot_in_namespace(
        writer: &std::sync::Mutex<Self>,
        id: u64,
        namespace: &SnapshotNamespace,
    ) -> Result<CommittedUpdate, c_int> {
        crate::snapshot_remove::remove(writer, crate::snapshot_remove::Target::Id(id, namespace))
    }

    pub(crate) fn prepare_snapshot_removal(
        &mut self,
        target: crate::snapshot_remove::Target<'_>,
    ) -> Result<crate::snapshot_remove::Prepared, c_int> {
        use crate::snapshot_remove::{Prepared, Removal, Target};
        let expected_owner = match &target {
            Target::Forwarded(_, _, epoch) => Some(*epoch),
            Target::Id(..) | Target::NamespaceName(..) | Target::UserName(_) => None,
        };
        if let Some(epoch) = expected_owner {
            if self.managed_owner().epoch() != epoch
                || self.managed_owner().admin_admission() != Ok(true)
            {
                return Err(-crate::ERESTART);
            }
            self.check_admin_owner()?;
        } else {
            self.refresh()?;
            self.ensure_owner()?;
        }
        if self.operations_disabled() {
            return Err(-libc::EROFS);
        }
        let (id, namespace) = match target {
            Target::UserName(name) => {
                let image_id = self.observed.observed.image_id.clone();
                (
                    self.named_snapshot(&image_id, name)?.id,
                    SnapshotNamespace::User,
                )
            }
            Target::NamespaceName(name, namespace) | Target::Forwarded(name, namespace, _) => {
                let image_id = self.observed.observed.image_id.clone();
                let entry = self
                    .find_snapshot(&image_id, |entry| {
                        snapshot_name_namespace_eq(&entry.namespace, namespace)
                            && entry.name == name
                    })?
                    .ok_or(-libc::ENOENT)?;
                (entry.id, entry.namespace)
            }
            Target::Id(id, namespace) => (id, namespace.clone()),
        };
        self.refresh()?;
        if expected_owner.is_some() {
            self.check_admin_owner()?;
        } else {
            self.ensure_owner()?;
        }
        if self.operations_disabled() {
            return Err(-libc::EROFS);
        }
        let permit = match self.watch.admit_write(self.observed.generation()) {
            Ok(permit) => permit,
            Err(error) => return Err(watched_errno(error)),
        };
        let image_id = self.observed.observed.image_id.clone();
        let entry = self.snapshot_by_id(&image_id, id)?;
        if entry.namespace != namespace {
            return Err(-libc::EINVAL);
        }
        // A format-1 snapshot is never protected, has no trash namespace, no
        // clone children and no upstream parent: the v2 map/trash/children
        // stages do not exist (spec "Snapshot remove").
        if self.snapshot_wire() == SnapshotWire::Legacy {
            let (pool, object_namespace) = self.contexts.metadata_location();
            return Ok(Prepared::Pending(Box::new(Removal {
                id,
                namespace,
                identity: ParentSpec {
                    pool,
                    namespace: object_namespace.to_vec(),
                    image_id,
                    snapshot_id: id,
                },
                generation: self.observed.generation(),
                expected_owner,
                permit,
                upstream: None,
            })));
        }
        // Reject protection before changing either map. A later failed
        // header removal retains earlier conservative map transitions.
        if self.protection_status(&image_id, id)? != 0 {
            return Err(-libc::EBUSY);
        }
        let newly_trashed = if matches!(entry.namespace, SnapshotNamespace::Trash { .. }) {
            false
        } else {
            match self.mutate_header(c"snapshot_trash_add", &id.to_le_bytes()) {
                0 => true,
                status if status == -libc::EEXIST => true,
                status if status == -libc::EOPNOTSUPP => false,
                status => return Err(status),
            }
        };
        if self.snapshot_has_live_children(&image_id, id)? {
            if !newly_trashed {
                return Err(-libc::EBUSY);
            }
            // Logical deletion retains the complete physical snapshot, map
            // and DATA ID while clones still inherit it by numeric identity.
            drop(permit);
            return Ok(Prepared::Complete(CommittedUpdate {
                mutation_status: 0,
                refresh_status: self.refresh_observed().map_or_else(|status| status, |()| 0),
            }));
        }
        let upstream = self.snapshot_upstream_detachment(id)?;
        let (pool, object_namespace) = self.contexts.metadata_location();
        Ok(Prepared::Pending(Box::new(Removal {
            id,
            namespace,
            identity: ParentSpec {
                pool,
                namespace: object_namespace.to_vec(),
                image_id,
                snapshot_id: id,
            },
            generation: self.observed.generation(),
            expected_owner,
            permit,
            upstream,
        })))
    }

    /// Check retained authority without acquiring a replacement owner. Used
    /// before upstream effects and again before final child retirement.
    pub(crate) fn validate_snapshot_removal(
        &mut self,
        plan: &crate::snapshot_remove::Removal,
    ) -> Result<(), c_int> {
        self.validate_retained_admin(&plan.permit, plan.generation, plan.expected_owner)
    }

    /// Validate actual retained authority; never reacquire a replacement owner
    /// after releasing the writer mutex for upstream work or callbacks.
    /// Request blocks gate new-request acceptance and are not re-evaluated
    /// here: an admitted operation keeps its authority until the epoch,
    /// generation, or ownership actually changes.
    fn validate_retained_admin(
        &mut self,
        permit: &WritePermit,
        generation: u64,
        expected_owner: Option<u64>,
    ) -> Result<(), c_int> {
        permit
            .check_generation(generation)
            .map_err(|error| match error {
                crate::rados_context::WritePermitError::Status(status)
                    if status == -libc::EAGAIN && permit.generation_changed(generation) =>
                {
                    -crate::ERESTART
                }
                crate::rados_context::WritePermitError::Status(status) => status,
                crate::rados_context::WritePermitError::OwnershipRestart => -crate::ERESTART,
            })?;
        // A retained forwarded operation re-checks receiver admission, so a
        // block installed after acceptance (removal -EROFS, group snapshot
        // -EBUSY) restarts it instead of letting it complete.
        if let Some(epoch) = expected_owner
            && (self.managed_owner().epoch() != epoch
                || self.managed_owner().admin_admission() != Ok(true))
        {
            return Err(-crate::ERESTART);
        }
        if self.capabilities.exclusive_lock {
            self.check_admin_owner()?;
        }
        Ok(())
    }

    pub(crate) fn finish_snapshot_removal(
        &mut self,
        plan: crate::snapshot_remove::Removal,
        upstream: Result<(), c_int>,
    ) -> Result<CommittedUpdate, c_int> {
        self.finish_snapshot_removal_inner(plan, upstream)
    }

    fn finish_snapshot_removal_inner(
        &mut self,
        plan: crate::snapshot_remove::Removal,
        upstream: Result<(), c_int>,
    ) -> Result<CommittedUpdate, c_int> {
        let authority = self.validate_snapshot_removal(&plan);
        let id = plan.id;
        let image_id = plan.identity.image_id;
        let selected_namespace = plan.namespace;
        let permit = plan.permit;
        // Earlier namespace/map effects remain committed on a later error.
        // DATA retirement must succeed before deleting the header identity.
        let mutation = (|| -> Result<(), c_int> {
            upstream?;
            authority?;
            self.refresh()?;
            if self.snapshot_wire() == SnapshotWire::Legacy {
                // D2 (lead, 2026-11-09): the format-1 header record is removed
                // BEFORE the pool snapshot ID is released, so a crash never
                // leaves a listed snapshot whose clones the OSD already trims.
                // Stock releases first (spec "Snapshot remove", stock order);
                // a release failure after a successful header removal leaks an
                // untrimmed pool snapshot ID and is reported, never returned.
                let name = self.snapshot_by_id(&image_id, id)?.name;
                crate::snapshot_remove::remove_legacy_snapshot(
                    &mut self.contexts,
                    &rustyrbd::migration_terminal::ImageRef {
                        format: rustyrbd::migration_terminal::ImageFormat::V1,
                        name: image_id.clone(),
                        ..Default::default()
                    },
                    id,
                    &name,
                )?;
                return Ok(());
            }
            if self.object_map_available() && self.capabilities.fast_diff {
                let successor = crate::snapshot_remove::snapshot_successor(
                    &self.observed.observed.head.snap_context().ids,
                    id,
                );
                match self.contexts.read_object_map_snapshot(&image_id, id) {
                    // A prior failed removal may already have cleaned this
                    // map. Continue DATA/header retirement without re-merging.
                    Err(status) if status == -libc::ENOENT => {}
                    map => {
                        let removed_map_valid = match &map {
                            Ok(bytes) if rustyrbd::LoadedObjectMap::decode(bytes).is_ok() => {
                                let head = self.observed.observed.head.clone();
                                self.contexts
                                    .observe_snapshot_allocated(&head, &image_id, id)
                                    .ok()
                                    .filter(|snapshot| {
                                        snapshot.user_version() == head.user_version()
                                    })
                                    .map(|snapshot| snapshot.flags() & 1 == 0)
                                    .ok_or(())
                            }
                            Ok(_) | Err(_) => Err(()),
                        };
                        if successor.is_none() {
                            self.map_refresh_required = true;
                        }
                        let status =
                            self.ownership
                                .mapped
                                .as_mut()
                                .map_or(-libc::EINVAL, |owner| {
                                    let fast_diff = self.capabilities.fast_diff;
                                    let mut provider = SnapshotMapRemovalIo {
                                        watch: &self.watch,
                                        map_access: &mut owner.leases.map_access,
                                        header: &mut owner.leases.header_lease,
                                        contexts: &mut self.contexts,
                                        image_id: &image_id,
                                        snapshot_id: id,
                                    };
                                    crate::snapshot_remove::finish_object_map_removal(
                                        map,
                                        removed_map_valid,
                                        successor,
                                        fast_diff,
                                        &mut provider,
                                    )
                                });
                        if status != 0 {
                            return Err(status);
                        }
                        if successor.is_none() {
                            self.reload_default_map()?;
                            self.map_refresh_required = false;
                        }
                    }
                }
            } else if self.object_map_available() {
                let removed = self.contexts.remove_object_map_snapshot(&image_id, id);
                if removed != 0 && removed != -libc::ENOENT {
                    return Err(removed);
                }
            }
            let saved_state_cleanup =
                if matches!(&selected_namespace, SnapshotNamespace::Mirror { .. })
                    && !crate::snapshot_remove::is_orphan_mirror(&selected_namespace)
                {
                    match crate::snapshot_remove::remove_mirror_state(&self.contexts, &image_id, id)
                    {
                        Err(status) if status == -libc::ENOENT => Ok(()),
                        result => result,
                    }
                } else {
                    Ok(())
                };
            crate::snapshot_remove::clean_mirror_state_before_retirement(
                &selected_namespace,
                saved_state_cleanup,
                || {
                    let released = self.contexts.release_data_snapshot(id);
                    if released != 0 && released != -libc::ENOENT {
                        return Err(released);
                    }
                    let removed = self.mutate_header(c"snapshot_remove", &id.to_le_bytes());
                    if removed == 0 { Ok(()) } else { Err(removed) }
                },
            )
        })();
        drop(permit);
        let refresh_status = self.refresh_observed().map_or_else(|status| status, |()| 0);
        Ok(CommittedUpdate {
            mutation_status: mutation.map_or_else(|status| status, |()| 0),
            refresh_status,
        })
    }

    /// Whether a journal session is installed (ready or failed).
    pub(crate) fn journal_is_open(&self) -> bool {
        matches!(self.journal, JournalLifecycle::Open(_))
    }

    /// Run one snapshot removal as a single journaled operation covering the
    /// trash marker, the upstream detach and the child retirement.
    pub(crate) fn journaled_remove(
        &mut self,
        target: crate::snapshot_remove::Target<'_>,
        chain: &mut Vec<ParentSpec>,
    ) -> Result<CommittedUpdate, c_int> {
        let (name, namespace) = self.snapshot_target_name_namespace(&target)?;
        self.begin_journal_op(|operation_id| JournalEvent::Snapshot {
            kind: JournalEventKind::Remove,
            operation_id,
            name: &name,
            namespace: namespace.clone(),
        })?;
        let result = self.remove_snapshot_inner(target, chain);
        self.finish_journal_op(result.as_ref().map_or_else(|errno| *errno, |_| 0));
        result
    }

    /// Retire one mirror snapshot through the retained owner: the
    /// JOURNALING feature-disable mirror stage runs under the exclusive lock,
    /// so no second owner is opened and no journal op event is appended.
    fn retire_mirror_snapshot(&mut self, namespace: &SnapshotNamespace, name: &[u8]) -> c_int {
        let mut chain = Vec::new();
        match self.remove_snapshot_inner(
            crate::snapshot_remove::Target::NamespaceName(name, namespace),
            &mut chain,
        ) {
            Ok(update) => {
                let image_id = self.observed.observed.image_id.clone();
                update.finish(|| self.contexts.notify_image_update(&image_id))
            }
            Err(status) => status,
        }
    }

    /// The snapshot name and namespace a remove event records.
    fn snapshot_target_name_namespace(
        &mut self,
        target: &crate::snapshot_remove::Target<'_>,
    ) -> Result<(Vec<u8>, SnapshotNamespace), c_int> {
        use crate::snapshot_remove::Target;
        Ok(match target {
            Target::UserName(name) => (name.to_vec(), SnapshotNamespace::User),
            Target::NamespaceName(name, namespace) | Target::Forwarded(name, namespace, _) => {
                (name.to_vec(), (*namespace).clone())
            }
            Target::Id(id, namespace) => {
                let image_id = self.observed.observed.image_id.clone();
                (
                    self.snapshot_by_id(&image_id, *id)?.name,
                    (*namespace).clone(),
                )
            }
        })
    }

    /// The unjournaled removal: prepare (idempotent trash marker), detach the
    /// upstream clone link, then retire the child snapshot.
    fn remove_snapshot_inner(
        &mut self,
        target: crate::snapshot_remove::Target<'_>,
        chain: &mut Vec<ParentSpec>,
    ) -> Result<CommittedUpdate, c_int> {
        use crate::snapshot_remove::Prepared;
        let prepared = self.prepare_snapshot_removal(target)?;
        let mut plan = match prepared {
            Prepared::Complete(update) => return Ok(update),
            Prepared::Pending(plan) => *plan,
        };
        let upstream = plan.upstream.take();
        let status = self.validate_snapshot_removal(&plan).and_then(|()| {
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
        self.finish_snapshot_removal_inner(plan, status)
    }

    fn snapshot_upstream_detachment(
        &mut self,
        id: u64,
    ) -> Result<Option<crate::snapshot_remove::Upstream>, c_int> {
        use crate::rados_context::SnapshotObserveError;
        use rustyrbd::{SnapshotObservationError, SnapshotRefreshError};
        let parent = loop {
            self.refresh()?;
            let image_id = self.observed.observed.image_id.clone();
            let head = &self.observed.observed.head;
            if head.parent().is_none() {
                return Ok(None);
            }
            let collect = (|| {
                let target = self
                    .contexts
                    .observe_snapshot_allocated(head, &image_id, id)?;
                let mut others = Vec::new();
                if target.parent_overlap().is_some() && head.parent_overlap().is_none() {
                    for other in head.snap_context().ids.iter().filter(|other| **other != id) {
                        others.push(
                            self.contexts
                                .observe_snapshot_allocated(head, &image_id, *other)?,
                        );
                    }
                }
                Ok::<_, SnapshotObserveError>((target, others))
            })();
            let (target, others) = match collect {
                Ok(cohort) => cohort,
                Err(SnapshotObserveError::Refresh(SnapshotRefreshError::Observation(
                    SnapshotObservationError::VersionChanged { .. },
                ))) => {
                    self.refresh_observed()?;
                    continue;
                }
                Err(error) => return Err(snapshot_errno(error)),
            };
            break rustyrbd::snapshot_parent_to_detach(head, &target, &others)
                .map_err(|_| -libc::EIO)?;
        };
        let Some(parent) = parent else {
            return Ok(None);
        };
        self.upstream_detachment(parent)
    }

    /// Build the shared registration detach/full parent cleanup from an actual
    /// stored parent identity. This does not open the parent's DATA chain.
    fn upstream_detachment(
        &mut self,
        parent: rustyrbd::ParentSpec,
    ) -> Result<Option<crate::snapshot_remove::Upstream>, c_int> {
        let clone_v2 =
            self.observed.observed.head.op_features().unwrap_or(0) & CLONE_CHILD_OP_FEATURE != 0;
        let contexts = if clone_v2 {
            match self.contexts.for_parent(&parent) {
                Ok(contexts) => contexts,
                Err(error) => {
                    let status = context_errno(error);
                    if status == -libc::ENOENT {
                        return Ok(None);
                    }
                    return Err(status);
                }
            }
        } else {
            self.contexts
                .duplicate_metadata_pair()
                .map_err(context_errno)?
        };
        let (pool, namespace) = self.contexts.metadata_location();
        Ok(Some(crate::snapshot_remove::Upstream {
            parent,
            contexts,
            clone_v2,
            child: rustyrbd::ChildImageSpec {
                pool,
                namespace: namespace.to_vec(),
                image_id: self.observed.observed.image_id.clone(),
            },
        }))
    }

    pub(crate) fn open_parent_snapshot_cleanup(
        contexts: RadosContextPair,
        image_id: &[u8],
    ) -> Result<Self, OpenRefusal> {
        let policy = Self::initial_lock_policy(&contexts)?;
        // Internal skip-parent open performs metadata refresh, not a parent
        // DATA-chain open. The real parent DATA context remains owned normally.
        Self::open_for(
            contexts,
            image_id,
            WritePurpose::ParentSnapshotCleanup,
            policy,
        )
    }

    pub(crate) fn block_parent_cleanup_requests(
        &self,
    ) -> Result<Option<crate::rados_context::RequestBlock>, c_int> {
        if self.capabilities.exclusive_lock {
            self.watch.managed_owner().block_requests(0).map(Some)
        } else {
            Ok(None)
        }
    }

    /// Roll the writable head back to one user snapshot while retaining the
    /// existing snapshot. Object-map images use their saved object map
    /// to keep data-object restoration and map state ordered together.
    /// When the snapshot map cannot be trusted, every object is rolled back
    /// and the head map remains conservatively pending until it is rebuilt.
    pub(crate) fn commit_rollback_snapshot(
        &mut self,
        name: &[u8],
        progress: impl FnMut(u64, u64) -> c_int,
    ) -> Result<CommittedUpdate, c_int> {
        self.refresh()?;
        if self.operations_disabled() {
            return Err(-libc::EROFS);
        }
        let image_id = self.observed.observed.image_id.clone();
        let snapshot = self.named_snapshot(&image_id, name)?;
        if snapshot.namespace != SnapshotNamespace::User {
            return Err(-libc::EINVAL);
        }
        self.commit_rollback_to(&snapshot, progress)
    }

    /// Restore the head from an already-resolved snapshot. This runs the full
    /// rollback preconditions (refresh, enabled operations and
    /// required local authority) and is the shared core of the user and group
    /// snapshot rollback paths.
    pub(crate) fn commit_rollback_to(
        &mut self,
        snapshot: &SnapshotInfo,
        progress: impl FnMut(u64, u64) -> c_int,
    ) -> Result<CommittedUpdate, c_int> {
        self.refresh()?;
        if self.operations_disabled() {
            return Err(-libc::EROFS);
        }
        // Parented images are supported: the rollback operates on the child's
        // own data objects only. The server-side selfmanaged rollback restores
        // absence for an object that did not exist at the target revision, so
        // a child object that inherited from the parent there stays absent and
        // keeps inheriting; it never copies parent data up. The object names,
        // maps and skip decisions all use the child layout, matching the pinned
        // reference, which has no parent check for rollback.
        self.prepare_local_try_update()?;
        let name = snapshot.name.clone();
        let namespace = snapshot.namespace.clone();
        self.begin_journal_op(|operation_id| JournalEvent::Snapshot {
            kind: JournalEventKind::Rollback,
            operation_id,
            name: &name,
            namespace: namespace.clone(),
        })?;
        let result = self.commit_rollback_inner(snapshot, progress);
        self.finish_journal_op(result.as_ref().map_or_else(|errno| *errno, |_| 0));
        result
    }

    /// The unjournaled rollback: object rollback, object-map restore and the
    /// internal resize, all absolute and idempotent.
    fn commit_rollback_inner(
        &mut self,
        snapshot: &SnapshotInfo,
        mut progress: impl FnMut(u64, u64) -> c_int,
    ) -> Result<CommittedUpdate, c_int> {
        let image_id = self.observed.observed.image_id.clone();

        let flags = if self.object_map_available() {
            match self.contexts.read_header_class(
                &image_id,
                c"get_flags",
                &snapshot.id.to_le_bytes(),
            ) {
                Ok(bytes) => match bytes.as_slice() {
                    [a, b, c, d, e, f, g, h] => {
                        Some(u64::from_le_bytes([*a, *b, *c, *d, *e, *f, *g, *h]))
                    }
                    _ => None,
                },
                Err(_) => None,
            }
        } else {
            None
        };
        let target_layout = (*self.layout).clone().with_image_size(snapshot.image_size);
        let target_object_count = target_layout.object_count();
        let snapshot_map = if flags.is_some_and(|flags| flags & 1 == 0) {
            let mut map_object = b"rbd_object_map.".to_vec();
            map_object.extend_from_slice(&image_id);
            map_object.extend_from_slice(format!(".{:016x}", snapshot.id).as_bytes());
            CString::new(map_object).ok().and_then(|object| {
                self.contexts
                    .read_class_object_in(&object, c"rbd", c"object_map_load", &[])
                    .ok()
                    .and_then(|reply| {
                        LoadedObjectMap::decode(&reply).ok().and_then(|map| {
                            let valid = map.object_count() >= target_object_count
                                && (0..map.object_count())
                                    .all(|index| map.state(index) != Some(ObjectState::Pending));
                            valid.then_some((map, reply))
                        })
                    })
            })
        } else {
            None
        };
        if self.object_map_available() && snapshot_map.is_none() {
            diag!(
                "WARNING RBD snapshot rollback uses conservative object-map state image={} snapshot={}",
                String::from_utf8_lossy(&image_id),
                snapshot.id
            );
        }

        // Rollback's internal resize installs local state but has no update
        // wrapper. Later rollback failure must not synthesize a resize event.
        if snapshot.image_size != self.layout.image_size() {
            self.commit_resize(snapshot.image_size, true, |_, _| 0)?
                .view_result()?;
        }
        let permit = match self.watch.admit_write(self.observed.generation()) {
            Ok(permit) => permit,
            Err(error) => return Err(watched_errno(error)),
        };
        let total = target_object_count;
        let mut status = 0;
        let mut object_name = Vec::new();
        let previous_map = if self.object_map_available() {
            let owner = self.ownership.mapped.as_ref().ok_or(-libc::EINVAL)?;
            if owner.leases.map_access.shortcuts_valid() {
                Some(owner.map.try_clone().map_err(map_decode_errno)?)
            } else {
                None
            }
        } else {
            None
        };
        if self.object_map_available() && total != 0 {
            let pending_status = self
                .ownership
                .mapped
                .as_mut()
                .map_or(-libc::EINVAL, |owner| {
                    owner.update(&self.watch, 0..total, ObjectState::Pending, None)
                });
            if pending_status != 0 {
                let release_status = self.release_owner();
                if release_status != 0 {
                    diag!("WARNING RBD rollback owner cleanup failed ({release_status})");
                }
                status = pending_status;
            } else if let Some(owner) = &mut self.ownership.mapped {
                owner.map.mark_all_pending();
            }
        }
        for object_number in 0..total {
            if status != 0 {
                break;
            }
            if let Err(error) = permit.check_generation(self.observed.generation()) {
                status = match error {
                    crate::rados_context::WritePermitError::Status(status) => status,
                    crate::rados_context::WritePermitError::OwnershipRestart => -crate::ERESTART,
                };
                break;
            }
            let head_state = previous_map
                .as_ref()
                .and_then(|map| map.state(object_number));
            if previous_map.is_some() && head_state.is_none() {
                status = -libc::EIO;
                break;
            }
            let snapshot_state = snapshot_map
                .as_ref()
                .and_then(|(map, _)| map.state(object_number));
            let skip = snapshot_state == Some(ObjectState::Nonexistent)
                && head_state == Some(ObjectState::Nonexistent);
            if !skip {
                let header_status = if let Some(owner) = &mut self.ownership.mapped {
                    owner.leases.header_lease.check()
                } else if let Some(owner) = &mut self.ownership.header {
                    owner.lease.check()
                } else {
                    0
                };
                if header_status != 0 {
                    status = header_status;
                    break;
                }
                self.layout
                    .write_object_name(object_number, &mut object_name);
                let object = match CString::new(object_name.as_slice()) {
                    Ok(object) => object,
                    Err(_) => {
                        status = -libc::EIO;
                        break;
                    }
                };
                let rollback = self.lane.rollback_object(
                    &permit,
                    &object,
                    self.observed.observed.head.snap_context(),
                    snapshot.id,
                );
                // The image snapshot was validated above. The pinned object
                // throttle tolerates real absence without requiring a map;
                // every other object error still stops the operation.
                if rollback != 0 && rollback != -libc::ENOENT {
                    status = rollback;
                    break;
                }
            }
            let callback_status = progress(object_number, total);
            if callback_status < 0 {
                status = callback_status;
                break;
            }
        }
        if status == 0
            && let Some((snapshot_map, snapshot_map_reply)) = snapshot_map
        {
            let restore_status = self
                .ownership
                .mapped
                .as_mut()
                .map_or(-libc::EINVAL, |owner| {
                    owner.leases.map_access.restore_snapshot_map(
                        &self.watch,
                        &mut owner.leases.header_lease,
                        &snapshot_map_reply,
                    )
                });
            if restore_status != 0 {
                status = restore_status;
            } else if let Some(owner) = &mut self.ownership.mapped {
                owner.map = snapshot_map;
            }
        }
        drop(permit);
        let refresh = self.refresh_observed();
        if status != 0 {
            return Err(status);
        }
        Ok(CommittedUpdate {
            mutation_status: 0,
            refresh_status: refresh.map_or_else(|status| status, |()| 0),
        })
    }

    /// Set the snapshot limit without publishing a HeaderUpdate event. The
    /// pinned request completes directly with the class result.
    pub(crate) fn set_snapshot_limit(&mut self, limit: u64) -> c_int {
        let input = limit.to_le_bytes();
        if let Err(status) = self.begin_journal_op(|id| JournalEvent::SnapshotLimit {
            operation_id: id,
            limit,
        }) {
            return status;
        }
        // Both formats issue `snapshot_set_limit`; the class counts the v1
        // snapshots on a format-1 header object and answers `-ERANGE` below
        // that count (spec "Snapshot rename and limit").
        let status = match self.snapshot_wire() {
            SnapshotWire::Legacy => {
                self.commit_legacy_header_mutation(c"snapshot_set_limit", &input)
            }
            SnapshotWire::V2 => self.commit_header_mutation(c"snapshot_set_limit", &input),
        };
        self.finish_journal_op(status);
        status
    }

    /// Commit metadata and install its watched view before publishing updates.
    /// The caller finishes the returned update outside its writer mutex while
    /// retaining accepted image-operation ownership.
    pub(crate) fn commit_metadata_mutation(
        &mut self,
        method: &std::ffi::CStr,
        input: &[u8],
        refresh_config: bool,
    ) -> Result<CommittedUpdate, c_int> {
        self.refresh()?;
        if self.operations_disabled() {
            return Err(-libc::EROFS);
        }
        let (key, value) = metadata_event_parts(method, input)?;
        self.begin_journal_op(|id| match value {
            Some(value) => JournalEvent::MetadataSet {
                operation_id: id,
                key,
                value,
            },
            None => JournalEvent::MetadataRemove {
                operation_id: id,
                key,
            },
        })?;
        let status = self.commit_header_mutation(method, input);
        self.finish_journal_op(status);
        if status != 0 {
            return Err(status);
        }
        if refresh_config {
            self.config_refresh_required = true;
        }
        let refresh = if refresh_config {
            self.refresh_observed_header_only()
        } else {
            self.refresh_observed()
        };
        Ok(CommittedUpdate {
            mutation_status: 0,
            refresh_status: refresh.map_or_else(|status| status, |()| 0),
        })
    }

    /// Commit a metadata update forwarded to this image's accepted owner.
    /// This path validates the retained epoch and lease but never acquires a
    /// replacement owner or repeats requester-side metadata preflight.
    pub(crate) fn commit_forwarded_metadata_mutation(
        &mut self,
        method: &std::ffi::CStr,
        input: &[u8],
        expected_epoch: u64,
        refresh_config: bool,
    ) -> Result<CommittedUpdate, c_int> {
        let managed = self.managed_owner();
        if managed.epoch() != expected_epoch || managed.admin_admission() != Ok(true) {
            return Err(-crate::ERESTART);
        }
        // A previous forwarded update may have published its own header
        // notification after the cached observation was refreshed. Refreshing
        // here captures that watched generation before write admission and
        // does not reacquire or replace the retained owner.
        self.refresh()?;
        self.check_admin_owner()?;
        if operations_disabled(self.observed.observed.head.op_features()) {
            return Err(-libc::EROFS);
        }
        let generation = self.observed.generation();
        let permit = self.watch.admit_write(generation).map_err(watched_errno)?;
        self.validate_retained_admin(&permit, generation, Some(expected_epoch))?;
        let (key, value) = metadata_event_parts(method, input)?;
        self.begin_journal_op(|id| match value {
            Some(value) => JournalEvent::MetadataSet {
                operation_id: id,
                key,
                value,
            },
            None => JournalEvent::MetadataRemove {
                operation_id: id,
                key,
            },
        })?;
        let status = self.mutate_header(method, input);
        self.finish_journal_op(status);
        drop(permit);
        if status != 0 {
            return Err(status);
        }
        if refresh_config {
            self.config_refresh_required = true;
        }
        let refresh = if refresh_config {
            self.refresh_observed_header_only()
        } else {
            self.refresh_observed()
        };
        Ok(CommittedUpdate {
            mutation_status: 0,
            refresh_status: refresh.map_or_else(|status| status, |()| 0),
        })
    }

    /// Commit a feature transition under this writer's authority, following
    /// the pinned owner step order (writer-feature-admission.md "Dynamic
    /// feature execution"): writes are drained and peer requests deferred
    /// while the header flags, feature mask and per-version map objects
    /// change, so no write is issued under a half-old profile. The final
    /// refresh reconfigures the retained lock/map state before the update
    /// notification publishes. `accepted_owner` is the epoch of a forwarded
    /// request; local requests acquire the owner they need.
    pub(crate) fn commit_update_features(
        writer: &std::sync::Mutex<Self>,
        features: u64,
        enabled: bool,
        accepted_owner: Option<u64>,
    ) -> Result<CommittedUpdate, c_int> {
        let mut current = writer.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(epoch) = accepted_owner {
            let managed = current.managed_owner();
            if managed.epoch() != epoch || managed.admin_admission() != Ok(true) {
                return Err(-crate::ERESTART);
            }
            current.refresh()?;
            current.check_admin_owner()?;
        } else {
            current.refresh()?;
            // Spec step 1: the disabled journal policy precedes ownership
            // routing, including this commit's own (idempotent) acquire.
            let _policy =
                current.disabled_journal_policy(!enabled && features & FEATURE_JOURNALING != 0);
            current.ensure_owner()?;
        }
        if current.operations_disabled() {
            return Err(-libc::EROFS);
        }
        // Drain accepted writes and defer peer requests for the whole
        // feature swap, map load/drop and final reconfiguration refresh.
        let generation = current.observed.generation();
        let permit = current
            .watch
            .admit_write(generation)
            .map_err(watched_errno)?;
        // Validate before blocking: our own block makes the receiver's
        // admission answer "not ready", which would restart a forwarded
        // request forever.
        current.validate_retained_admin(&permit, generation, accepted_owner)?;
        let block = current.block_peer_requests(0)?;
        let snapshots: Vec<u64> = current.observed.observed.head.snap_context().ids.clone();
        let (mutation_status, refresh_status) = (|| {
            let current_features = current.observed.observed.head.header().features;
            let effective = match crate::image_api::lock_exclusive::validate_feature_update(
                current_features,
                features,
                enabled,
            ) {
                Ok(effective) => effective,
                Err(status) => return (status, 0),
            };
            let status = if effective & FEATURE_JOURNALING != 0 {
                // The JOURNALING toggle is the S9 local path; its bit is
                // never journaled (spec "Op events").
                if enabled {
                    feature_update_enable(&mut *current, current_features, effective, &snapshots)
                } else {
                    feature_update_disable(&mut *current, current_features, effective, &snapshots)
                }
            } else {
                match current.begin_journal_op(|operation_id| JournalEvent::FeatureUpdate {
                    operation_id,
                    features: effective,
                    enabled,
                }) {
                    Ok(()) => {
                        let status = if enabled {
                            feature_update_enable(
                                &mut *current,
                                current_features,
                                effective,
                                &snapshots,
                            )
                        } else {
                            feature_update_disable(
                                &mut *current,
                                current_features,
                                effective,
                                &snapshots,
                            )
                        };
                        current.finish_journal_op(status);
                        status
                    }
                    Err(status) => status,
                }
            };
            if status != 0 {
                return (status, 0);
            }
            let refresh = current
                .refresh_observed()
                .map_or_else(|status| status, |()| 0);
            (0, refresh)
        })();
        drop(block);
        drop(permit);
        if mutation_status != 0 {
            return Err(mutation_status);
        }
        Ok(CommittedUpdate {
            mutation_status: 0,
            refresh_status,
        })
    }

    fn commit_header_mutation(&mut self, method: &std::ffi::CStr, input: &[u8]) -> c_int {
        self.commit_header_mutation_on(SnapshotWire::V2, method, input)
    }

    /// The format-1 counterpart of [`Self::commit_header_mutation`]: the same
    /// refresh/owner/permit sequence, with the class call on `<name>.rbd`.
    fn commit_legacy_header_mutation(&mut self, method: &std::ffi::CStr, input: &[u8]) -> c_int {
        self.commit_header_mutation_on(SnapshotWire::Legacy, method, input)
    }

    fn commit_header_mutation_on(
        &mut self,
        wire: SnapshotWire,
        method: &std::ffi::CStr,
        input: &[u8],
    ) -> c_int {
        if let Err(status) = self.refresh() {
            return status;
        }
        if let Err(status) = self.ensure_owner() {
            return status;
        }
        let permit = match self.watch.admit_write(self.observed.generation()) {
            Ok(permit) => permit,
            Err(error) => return watched_errno(error),
        };
        let status = match wire {
            SnapshotWire::Legacy => self.mutate_legacy_header(method, input),
            SnapshotWire::V2 => self.mutate_header(method, input),
        };
        drop(permit);
        status
    }

    /// The pinned flatten plan for the currently watched clone head: the
    /// inherited byte range clamped to the direct parent, the child objects
    /// covering it, and the observed parent chain. The chain is observed once
    /// per metadata epoch (`parent_layers`); overlap and object count are
    /// derived from the current head on every call. A head without a parent
    /// reports `-EINVAL`.
    pub(crate) fn flatten_plan(&mut self) -> Result<FlattenPlan, c_int> {
        let head = &self.observed.observed.head;
        head.parent().ok_or(-libc::EINVAL)?;
        let raw_overlap = head.parent_overlap().unwrap_or(0);
        let detach_child = head.header().features & FEATURE_DEEP_FLATTEN != 0
            || head.snap_context().ids.is_empty();
        let layers = match &self.parent_layers {
            Some(layers) => Arc::clone(layers),
            None => {
                // The same chain observation the image read path uses, so
                // copy-up and flatten read through a live destination's
                // migration source too.
                let layers: Arc<[_]> = crate::image_api::observe_parent_chain(
                    &self.contexts,
                    &self.observed.observed,
                    raw_overlap,
                )?
                .into();
                for (layer, cryptor) in layers.iter().zip(&self.parent_cryptors) {
                    layer.crypto.store(cryptor.clone());
                }
                self.parent_layers = Some(Arc::clone(&layers));
                layers
            }
        };
        let overlap = raw_overlap.min(layers.first().map_or(0, |layer| layer.layout.image_size()));
        let object_count = self
            .layout
            .as_ref()
            .clone()
            .with_image_size(overlap)
            .object_count();
        Ok(FlattenPlan {
            overlap: crate::parent_read::data_area_overlap(overlap, self.cryptor.as_deref()),
            object_count,
            detach_child,
            layers,
        })
    }

    /// Read one inherited child object through the parent chain (bytes absent
    /// from every layer stay zero) and copy it up with the pinned `copyup`
    /// class method, which never clobbers an existing child object.
    pub(crate) fn flatten_object(
        &mut self,
        permit: &WritePermit,
        plan: &FlattenPlan,
        object_number: u64,
        empty_baseline: &mut bool,
    ) -> c_int {
        *empty_baseline = false;
        let generation = self.observed.generation();
        let epoch = self.managed_owner().epoch();
        let object_size = self.layout.object_size() as usize;
        let mut data = Vec::new();
        if data.try_reserve_exact(object_size).is_err() {
            return -libc::ENOMEM;
        }
        data.resize(object_size, 0);
        let mut materialized_end = 0usize;
        // Child object bytes are interleaved in the image when C>1. Inverse
        // mapping is independent of the captured child HEAD size: old overlap
        // can still be needed during shrink snapshot preservation.
        let mapping = self.layout.as_ref().clone().with_image_size(u64::MAX);
        if let Some(cryptor) = &self.cryptor {
            let mut crypto_offset = 0u64;
            while crypto_offset < self.layout.object_size() {
                let Some((logical, span)) = mapping.object_span(
                    object_number,
                    crypto_offset,
                    self.layout.object_size() - crypto_offset,
                ) else {
                    return -libc::EIO;
                };
                let raw_end = logical.saturating_add(span);
                let payload_start = logical.max(cryptor.data_offset());
                let payload_end = raw_end;
                if payload_start < payload_end {
                    let start = crypto_offset as usize + (payload_start - logical) as usize;
                    let end = start + (payload_end - payload_start) as usize;
                    let parent_offset = payload_start - cryptor.data_offset();
                    if parent_offset < plan.overlap {
                        let inherited = (payload_end - payload_start)
                            .min(plan.overlap.saturating_sub(parent_offset));
                        let coverage = match Self::read_parent_span(
                            plan,
                            parent_offset,
                            &mut data[start..start + inherited as usize],
                        ) {
                            Ok(coverage) => coverage,
                            Err(status) => return status,
                        };
                        if let Err(status) = extend_materialized_prefix(
                            &mut materialized_end,
                            start,
                            coverage,
                            cryptor.sector_size(),
                        ) {
                            return status;
                        }
                    }
                    if cryptor
                        .crypt_blocks(&mut data[start..end], parent_offset, false)
                        .is_err()
                    {
                        return -libc::EIO;
                    }
                }
                if raw_end <= logical {
                    return -libc::EIO;
                }
                crypto_offset += span;
            }
        } else {
            let mut object_offset = 0u64;
            while object_offset < self.layout.object_size() {
                let Some((logical, span)) = mapping.object_span(
                    object_number,
                    object_offset,
                    self.layout.object_size() - object_offset,
                ) else {
                    break;
                };
                if logical >= plan.overlap {
                    break;
                }
                let length = span.min(plan.overlap - logical);
                let at = object_offset as usize;
                let coverage = match Self::read_parent_span(
                    plan,
                    logical,
                    &mut data[at..at + length as usize],
                ) {
                    Ok(coverage) => coverage,
                    Err(status) => return status,
                };
                if let Err(status) =
                    extend_materialized_prefix(&mut materialized_end, at, coverage, 1)
                {
                    return status;
                }
                object_offset += span;
            }
        }
        if materialized_end == 0 {
            *empty_baseline = true;
            return 0;
        }
        if let Err(status) = self
            .validate_retained_data(permit, generation, epoch)
            .and_then(|()| self.prepare_owned_default_object(object_number))
        {
            return status;
        }
        let mut name = Vec::new();
        self.layout.write_object_name(object_number, &mut name);
        let Ok(object) = CString::new(name) else {
            return -libc::EIO;
        };
        let status = self
            .lane
            .copyup_object(permit, &object, &data[..materialized_end]);
        if status != 0 {
            return status;
        }
        if let Err(status) = self.publish_copyup_snapshot_maps(object_number) {
            return status;
        }
        self.finish_default_object(object_number)
            .map_or_else(|status| status, |_| 0)
    }

    fn read_parent_span(
        plan: &FlattenPlan,
        logical: u64,
        data: &mut [u8],
    ) -> Result<crate::parent_read::ParentCoverage, c_int> {
        crate::parent_read::read_parent_layers_with_coverage(
            |index| {
                plan.layers
                    .get(index)
                    .map(crate::image_api::ParentLayer::data_layer)
            },
            0,
            plan.overlap,
            logical,
            data,
            &mut Vec::new(),
        )
    }

    /// Whether an inherited child object may be replaced without copy-up
    /// (RBDIO-3, clone-write-copyup.md "full CHILD OBJECT replacement"): the
    /// object-local mutation covers the whole object and needs none of its
    /// prior bytes, and no child snapshot exists that must keep the inherited
    /// prewrite contents. Encrypted heads, migration and every non-image
    /// purpose keep the copy-up path.
    fn replaces_inherited_object(&self, object_offset: u64, length: u64) -> bool {
        whole_object_bypass(
            object_offset,
            length,
            self.layout.object_size(),
            self.observed.observed.head.snap_context().ids.is_empty(),
        ) && self.cryptor.is_none()
            && self.purpose == WritePurpose::Image
            && self.migration_state.is_none()
    }

    fn object_inherits(&self, object_number: u64) -> bool {
        self.parent_spec.is_some()
            && self
                .layout
                .object_span(object_number, 0, 1)
                .is_some_and(|(logical, _)| {
                    logical < self.observed.observed.head.parent_overlap().unwrap_or(0)
                })
    }

    /// Publish inherited baseline presence in every child snapshot that owns
    /// this object, with only the per-snapshot `object_map_update` calls (no
    /// snapshot map load): each update carries the NONEXISTENT current-state
    /// filter, so an entry that already records the object stays unchanged.
    /// A map error invalidates that snapshot's shortcut before any caller may
    /// detach the parent or acknowledge the final mutation.
    fn publish_copyup_snapshot_maps(&mut self, number: u64) -> Result<(), c_int> {
        if !self.object_map_available() {
            return Ok(());
        }
        let image_id = self.image_id().to_vec();
        let snapshots = self.snapshot_sizes()?;
        let fast_diff = self.observed.observed.head.header().features & FEATURE_FAST_DIFF != 0;
        let layout = self.layout.as_ref().clone();
        let states = copyup_snapshot_states(
            snapshots
                .iter()
                .rev()
                .map(|&(id, size)| (id, layout.clone().with_image_size(size).object_count())),
            number,
            fast_diff,
        );
        for (id, state) in states {
            let update = (|| {
                let owner = self.ownership.mapped.as_mut().ok_or(-libc::EINVAL)?;
                let status = owner.leases.header_lease.check();
                if status != 0 {
                    return Err(status);
                }
                let status = self
                    .contexts
                    .update_copyup_snapshot_map(&image_id, id, number, state);
                if status != 0 {
                    return Err(status);
                }
                Ok(())
            })();
            if let Err(status) = update {
                let mut flags = 3u64.to_le_bytes().to_vec();
                flags.extend_from_slice(&3u64.to_le_bytes());
                flags.extend_from_slice(&id.to_le_bytes());
                let invalidated = self
                    .ownership
                    .mapped
                    .as_mut()
                    .map_or(-libc::EINVAL, |owner| {
                        owner.leases.header_lease.mutate(c"set_flags", &flags)
                    });
                if invalidated != 0 {
                    diag!(
                        "WARNING copyup snapshot map invalidation failed (snapshot={id} status={invalidated})"
                    );
                }
                return Err(status);
            }
        }
        Ok(())
    }

    /// The cached `(id, image size)` list of the current SnapContext; built
    /// once per installed head. A snapshot lookup that refreshes the head
    /// restarts the build so no ID list outlives its head.
    fn snapshot_sizes(&mut self) -> Result<Arc<[(u64, u64)]>, c_int> {
        loop {
            if let Some(sizes) = &self.snapshot_sizes {
                return Ok(Arc::clone(sizes));
            }
            let epoch = self.view_epoch;
            let image_id = self.image_id().to_vec();
            let ids = self.observed.observed.head.snap_context().ids.clone();
            let mut sizes = Vec::new();
            sizes
                .try_reserve_exact(ids.len())
                .map_err(|_| -libc::ENOMEM)?;
            for id in ids {
                sizes.push((id, self.snapshot_by_id(&image_id, id)?.image_size));
            }
            if self.view_epoch == epoch {
                let sizes: Arc<[(u64, u64)]> = sizes.into();
                self.snapshot_sizes = Some(Arc::clone(&sizes));
                return Ok(sizes);
            }
        }
    }

    /// Idempotent baseline creation after an asserted mutation found no child.
    fn copyup_clone_object(
        &mut self,
        permit: &WritePermit,
        object_number: u64,
    ) -> Result<bool, c_int> {
        if !self.object_inherits(object_number) {
            return Ok(false);
        }
        let plan = self.flatten_plan()?;
        let mut empty_baseline = false;
        let status = self.flatten_object(permit, &plan, object_number, &mut empty_baseline);
        if status == 0 {
            Ok(empty_baseline)
        } else {
            Err(status)
        }
    }

    /// Comparisons and trim need an existing inherited baseline before their
    /// own transaction. Never replace data discovered in a competing child.
    fn materialize_clone_object(
        &mut self,
        permit: &WritePermit,
        object_number: u64,
    ) -> Result<(), c_int> {
        if !self.object_inherits(object_number) || self.probe_object(object_number)? {
            return Ok(());
        }
        self.copyup_clone_object(permit, object_number).map(|_| ())
    }

    /// Copy inherited data, detach the actual upstream registration/full freed
    /// Trash snapshot, then detach this HEAD. Caller activity/write admission
    /// survives callbacks and upstream work outside the writer mutex.
    ///
    pub(crate) fn commit_flatten(
        writer: &std::sync::Mutex<Self>,
        progress: impl FnMut(u64, u64) -> c_int,
    ) -> Result<CommittedUpdate, c_int> {
        Self::commit_flatten_with_owner(writer, None, progress)
    }

    /// Execute only under the epoch accepted by the administrative receiver.
    pub(crate) fn commit_forwarded_flatten(
        writer: &std::sync::Mutex<Self>,
        epoch: u64,
        progress: impl FnMut(u64, u64) -> c_int,
    ) -> Result<CommittedUpdate, c_int> {
        Self::commit_flatten_with_owner(writer, Some(epoch), progress)
    }

    fn commit_flatten_with_owner(
        writer: &std::sync::Mutex<Self>,
        accepted_owner: Option<u64>,
        mut progress: impl FnMut(u64, u64) -> c_int,
    ) -> Result<CommittedUpdate, c_int> {
        let (plan, parent, permit, generation, owner_epoch) = {
            let mut current = writer.lock().unwrap_or_else(|p| p.into_inner());
            current.refresh()?;
            if let Some(epoch) = accepted_owner {
                if current.managed_owner().epoch() != epoch
                    || current.managed_owner().admin_admission() != Ok(true)
                {
                    return Err(-crate::ERESTART);
                }
                current.check_admin_owner()?;
            } else {
                current.ensure_owner()?;
            }
            if current.operations_disabled() {
                return Err(-libc::EROFS);
            }
            let plan = current.flatten_plan()?;
            let parent = current
                .observed
                .observed
                .head
                .parent()
                .cloned()
                .ok_or(-libc::EINVAL)?;
            let generation = current.observed.generation();
            let permit = current
                .watch
                .admit_write(generation)
                .map_err(watched_errno)?;
            let epoch = accepted_owner.or_else(|| {
                current
                    .capabilities
                    .exclusive_lock
                    .then(|| current.managed_owner().epoch())
            });
            // The operation starts before the copy-up pre-work (D1).
            current.begin_journal_op(|operation_id| JournalEvent::Flatten { operation_id })?;
            (plan, parent, permit, generation, epoch)
        };
        let result = (|| -> Result<CommittedUpdate, c_int> {
            for object_number in 0..plan.object_count {
                {
                    let mut current = writer.lock().unwrap_or_else(|p| p.into_inner());
                    current.validate_retained_admin(&permit, generation, owner_epoch)?;
                    let status = current.flatten_object(&permit, &plan, object_number, &mut false);
                    if status != 0 {
                        return Err(status);
                    }
                }
                let status = progress(object_number, plan.object_count);
                if status < 0 {
                    return Err(status);
                }
            }
            {
                // The reference rewrites the encrypted clone's RBDL magic back to LUKS between
                // the object copy and the parent detach (luks FlattenRequest); without it the
                // flattened image is unloadable by every library.
                let mut current = writer.lock().unwrap_or_else(|p| p.into_inner());
                current.validate_retained_admin(&permit, generation, owner_epoch)?;
                if plan.detach_child && current.cryptor().is_some() {
                    current.restore_luks_magic(&permit)?;
                }
            }
            let upstream = {
                let mut current = writer.lock().unwrap_or_else(|p| p.into_inner());
                current.validate_retained_admin(&permit, generation, owner_epoch)?;
                if plan.detach_child {
                    current.upstream_detachment(parent)?
                } else {
                    None
                }
            };
            drop(plan);
            let upstream = match upstream {
                Some(upstream) => upstream.detach(&mut Vec::new()),
                None => Ok(()),
            };
            let mut current = writer.lock().unwrap_or_else(|p| p.into_inner());
            let mutation = (|| -> Result<(), c_int> {
                upstream?;
                current.validate_retained_admin(&permit, generation, owner_epoch)?;
                let mut status = current.mutate_header(c"parent_detach", &[]);
                if status == -libc::EOPNOTSUPP {
                    status = current.mutate_header(c"remove_parent", &[]);
                }
                if status == 0 || status == -libc::ENOENT {
                    Ok(())
                } else {
                    Err(status)
                }
            })();
            drop(permit);
            let refresh_status = current
                .refresh_observed()
                .map_or_else(|status| status, |()| 0);
            Ok(CommittedUpdate {
                mutation_status: mutation.map_or_else(|status| status, |()| 0),
                refresh_status,
            })
        })();
        {
            let mut current = writer.lock().unwrap_or_else(|p| p.into_inner());
            let status = result
                .as_ref()
                .map_or_else(|errno| *errno, |update| update.mutation_status);
            current.finish_journal_op(status);
        }
        result
    }

    /// Flatten of an encrypted clone: write the standard LUKS magic (primary, and the
    /// LUKS2 secondary header) back over the clone magic of the raw header.
    fn restore_luks_magic(&mut self, permit: &WritePermit) -> Result<(), c_int> {
        let generation = self.observed.generation();
        let epoch = self.managed_owner().epoch();
        let mut prefix = [0u8; 16];
        if self.read_data(0, 0, &mut prefix, None)? != prefix.len() {
            return Err(-libc::EIO);
        }
        let plan = rustyrbd::luks::flatten_restore_plan(&prefix).map_err(|_| -libc::EILSEQ)?;
        let Some(secondary) = plan else {
            return Ok(());
        };
        let grant = self.unjournaled_grant()?;
        if let Some(offset) = secondary {
            let mut magic = [0u8; 6];
            if self.read_data(offset, offset, &mut magic, None)? != magic.len()
                || &magic != rustyrbd::luks::CLONE_SECONDARY
            {
                return Err(-libc::EILSEQ);
            }
            self.write_raw_data_admitted(
                offset,
                &[rustyrbd::luks::SECONDARY],
                rustyrbd::luks::SECONDARY.len(),
                permit,
                (generation, epoch),
                &grant,
            )?;
        }
        self.write_raw_data_admitted(
            0,
            &[rustyrbd::luks::MAGIC],
            rustyrbd::luks::MAGIC.len(),
            permit,
            (generation, epoch),
            &grant,
        )?;
        Ok(())
    }

    /// Stable image ID resolved before the watched head was published.
    pub fn image_id(&self) -> &[u8] {
        &self.observed.observed.image_id
    }

    /// The head source of this writer: `Legacy` for a format-1 image (whose
    /// stable selector is its name, not an ID), `V2` otherwise.
    pub fn head_source(&self) -> Option<HeadSource> {
        self.watch.head_source()
    }

    /// The snapshot wire format of this writer's head (WP-5 S6): the ONE
    /// format decision every snapshot mutation takes. A `Legacy` head uses the
    /// old-snapshot class calls (`snap_add`, `snap_remove`, `snap_rename`,
    /// `snapshot_set_limit`) on `<name>.rbd`; a `V2` head keeps the namespace
    /// payloads on `rbd_header.<id>` (spec "Snapshot create", "Snapshot
    /// remove", "Snapshot rename and limit", cls_rbd.md B.9b).
    pub(crate) fn snapshot_wire(&self) -> SnapshotWire {
        match self.head_source() {
            Some(HeadSource::Legacy) => SnapshotWire::Legacy,
            _ => SnapshotWire::V2,
        }
    }

    /// Submit one class mutation to the format-1 header object `<name>.rbd`
    /// (spec "Common rules for every v1 mutation": the header-object op
    /// carries an empty SnapContext and the metadata ioctx). A featureless v1
    /// head has no object map or managed lock, so no lease mediates the call.
    fn mutate_legacy_header(&mut self, method: &std::ffi::CStr, input: &[u8]) -> c_int {
        // The watched header object of a `Legacy` head is `<name>.rbd`.
        let object = self.watch.header_object().to_owned();
        let status = self
            .contexts
            .write_metadata_class_object(&object, c"rbd", method, input);
        if status == 0 {
            self.require_refresh();
        }
        status
    }

    /// The single admission check of every administrative mutation: a
    /// format-1 head answers with its addendum row before any RADOS write or
    /// class call ([`HeadSource::admin_admission`]).
    pub(crate) fn admin_admission(&self, op: crate::rados_context::AdminOp) -> Result<(), c_int> {
        match self
            .head_source()
            .map_or(crate::rados_context::AdminAdmission::Proceed, |source| {
                source.admin_admission(op)
            }) {
            crate::rados_context::AdminAdmission::Proceed => Ok(()),
            // The entry point returns this status; `0` is a success answer
            // that has nothing to do on a format-1 head.
            crate::rados_context::AdminAdmission::Answer(status) => Err(status),
        }
    }

    /// The WP-5 S5 unit-test writer of a featureless format-1 head: a test
    /// watch and write lane (both recording into `crate::rados_context::
    /// write_data::test_ops`), a featureless head and the legacy layout. It
    /// admits a local resize without a live registration.
    #[cfg(test)]
    pub fn for_test_legacy_resize(
        contexts: RadosContextPair,
        watch: HeaderWatch,
        lane: WriteLane,
        observed: crate::rados_context::ImageHeadObservation,
        layout: Arc<ImageLayout>,
    ) -> Self {
        let capabilities = WriterCapabilities::from_features(0).expect("a featureless v1 head");
        let observed = WatchedHeadObservation::initial(observed, &watch);
        // A format-1 head resolves its data pool to the metadata pool; the
        // refreshed pool check compares against this value.
        let data_pool = contexts.data_pool_id();
        Self {
            contexts,
            purpose: WritePurpose::Image,
            ownership: ImageOwner::default(),
            watch,
            lane,
            observed,
            migration_state: None,
            metadata_view: None,
            shrinking_layout: None,
            refresh_required: false,
            map_refresh_required: false,
            layout,
            data_pool,
            capabilities,
            read_only: false,
            read_only_mask_cleared: false,
            discard_granularity: 0,
            discard_on_zeroed_write_same: true,
            config_refresh_required: false,
            parent_spec: None,
            cryptor: None,
            parent_cryptors: Vec::new(),
            #[cfg(feature = "experimental-aio")]
            read_admission: Arc::new(ReadAdmissionStore::new()),
            renamed_image_name: None,
            journal: JournalLifecycle::Closed,
            journal_replay: false,
            journal_policy: JournalAcquirePolicy::default(),
            journal_op: None,
            view_epoch: 0,
            parent_layers: None,
            snapshot_sizes: None,
            #[cfg(feature = "lab-diagnostics")]
            lab_validation_loss: 0,
        }
    }

    /// Effective data pool after the latest supported head observation.
    pub fn data_pool_id(&mut self) -> Result<i64, c_int> {
        self.refresh()?;
        Ok(self.data_pool)
    }

    /// The unit-test writer of an observed format-2 head over a fake provider:
    /// a test watch and write lane, the head's layout and the same read-only
    /// and capability derivation as [`Self::open_with_observed`]. Used by the
    /// NON_PRIMARY read-only gate matrix.
    #[cfg(test)]
    pub fn for_test_head(
        contexts: RadosContextPair,
        watch: HeaderWatch,
        lane: WriteLane,
        observed: crate::rados_context::ImageHeadObservation,
        layout: Arc<ImageLayout>,
    ) -> Result<Self, c_int> {
        let (capabilities, read_only) =
            writer_state(WritePurpose::Image, observed.head.header().features, false)
                .map_err(OpenRefusal::errno)?;
        let parent_spec = observed.head.parent().cloned();
        let observed = WatchedHeadObservation::initial(observed, &watch);
        let data_pool = contexts.data_pool_id();
        Ok(Self {
            contexts,
            purpose: WritePurpose::Image,
            ownership: ImageOwner::default(),
            watch,
            lane,
            observed,
            migration_state: None,
            metadata_view: None,
            shrinking_layout: None,
            refresh_required: false,
            map_refresh_required: false,
            layout,
            data_pool,
            capabilities,
            read_only,
            read_only_mask_cleared: false,
            discard_granularity: 0,
            discard_on_zeroed_write_same: true,
            config_refresh_required: false,
            parent_spec,
            cryptor: None,
            parent_cryptors: Vec::new(),
            #[cfg(feature = "experimental-aio")]
            read_admission: Arc::new(ReadAdmissionStore::new()),
            renamed_image_name: None,
            journal: JournalLifecycle::Closed,
            journal_replay: false,
            journal_policy: JournalAcquirePolicy::default(),
            journal_op: None,
            view_epoch: 0,
            parent_layers: None,
            snapshot_sizes: None,
            #[cfg(feature = "lab-diagnostics")]
            lab_validation_loss: 0,
        })
    }

    /// Open an image by name and register its header watch before accepting
    /// writes. The passed pair owns its private contexts; the caller's ioctx
    /// remains the caller's property.
    pub fn open_by_name(
        mut contexts: RadosContextPair,
        image_name: &[u8],
    ) -> Result<Self, OpenRefusal> {
        let policy = Self::initial_lock_policy(&contexts)?;
        // The v2 ID object is probed first; only a name without one opens the
        // format-1 `<name>.rbd` header (write path addendum, "Writable open").
        match contexts.observe_image_id(image_name) {
            Err(crate::rados_context::ClassReadError::Remote(status))
                if status == -libc::ENOENT =>
            {
                Self::open_legacy(contexts, image_name, policy)
            }
            Err(error) => Err(read_errno(error).into()),
            Ok(id) => {
                let resolved = contexts
                    .observe_read_only_head_by_id_allocated(id.value)
                    .map_err(head_errno)?;
                let purpose = if crate::migration_api::native_import_destination_state(
                    &mut contexts,
                    &resolved.image_id,
                )?
                .is_some()
                {
                    WritePurpose::NativeImport
                } else {
                    WritePurpose::Image
                };
                Self::open_for(contexts, &resolved.image_id, purpose, policy)
            }
        }
    }

    /// Writable open of a format-1 image by name. The legacy head source
    /// (featureless head, `snap_list` SnapContext, 12-hex object names, data
    /// ioctx = metadata ioctx) and the `<name>.rbd` watch are installed before
    /// the writer is published; a registration failure fails the open.
    fn open_legacy(
        mut contexts: RadosContextPair,
        image_name: &[u8],
        policy: crate::rados_context::LockPolicy,
    ) -> Result<Self, OpenRefusal> {
        let legacy = contexts
            .observe_legacy_head(image_name)
            .map_err(crate::image_api::legacy_errno)?;
        // Only the abort revert may write a marker header.
        legacy.writable_admission()?;
        let observed = crate::rados_context::ImageHeadObservation {
            image_id: image_name.to_vec(),
            head: legacy.head,
        };
        Self::open_with_observed(
            contexts,
            observed,
            HeadSource::Legacy,
            WritePurpose::Image,
            policy,
        )
    }

    /// Resolve the existing ID through directory/trash before opening its
    /// header. This function publishes a watched head only after admission.
    pub fn open_by_id(
        mut contexts: RadosContextPair,
        image_id: &[u8],
    ) -> Result<Self, OpenRefusal> {
        contexts
            .resolve_open_image_name(image_id)
            .map_err(read_errno)?;
        let policy = Self::initial_lock_policy(&contexts)?;
        let purpose =
            if crate::migration_api::native_import_destination_state(&mut contexts, image_id)?
                .is_some()
            {
                WritePurpose::NativeImport
            } else {
                WritePurpose::Image
            };
        Self::open_for(contexts, image_id, purpose, policy)
    }

    /// Open only a staged EXECUTING migration destination. Its data writes use
    /// ordinary watch, lock, durability and object-map transitions.
    pub(crate) fn open_migration_destination(
        contexts: RadosContextPair,
        image_id: &[u8],
    ) -> Result<Self, OpenRefusal> {
        let policy = Self::initial_lock_policy(&contexts)?;
        Self::open_for(
            contexts,
            image_id,
            WritePurpose::MigrationDestination,
            policy,
        )
    }

    /// Open the source of a paired migration abort (B5). The header must carry
    /// the SRC record in ABORTING; the revert writes the destination delta into
    /// the source HEAD with the source's own snap context.
    ///
    /// A format-1 source has no image ID: the write target is opened by name
    /// through the legacy head (`<name>.rbd`, `snap_list` SnapContext, 12-hex
    /// object names), the same handle a format-1 writable open installs.
    pub(crate) fn open_migration_source(
        contexts: RadosContextPair,
        image: &rustyrbd::migration_terminal::ImageRef,
    ) -> Result<Self, OpenRefusal> {
        let policy = Self::initial_lock_policy(&contexts)?;
        if image.is_v1() {
            let mut contexts = contexts;
            let legacy = contexts
                .observe_legacy_head(&image.name)
                .map_err(crate::image_api::legacy_errno)?;
            let observed = crate::rados_context::ImageHeadObservation {
                // A legacy handle keeps the name in `image_id` as its watch
                // target (the format is the head source, not the ID).
                image_id: image.name.clone(),
                head: legacy.head,
            };
            return Self::open_with_observed(
                contexts,
                observed,
                HeadSource::Legacy,
                WritePurpose::MigrationSource,
                policy,
            );
        }
        Self::open_for(contexts, &image.id, WritePurpose::MigrationSource, policy)
    }

    fn initial_lock_policy(
        contexts: &RadosContextPair,
    ) -> Result<crate::rados_context::LockPolicy, c_int> {
        Ok(
            if contexts.rbd_config_bool(c"rbd_auto_exclusive_lock_until_manual_request")? {
                crate::rados_context::LockPolicy::Automatic
            } else {
                crate::rados_context::LockPolicy::Standard
            },
        )
    }

    fn open_for(
        mut contexts: RadosContextPair,
        image_id: &[u8],
        purpose: WritePurpose,
        policy: crate::rados_context::LockPolicy,
    ) -> Result<Self, OpenRefusal> {
        // Pinned open refreshes metadata before registering its watch. A
        // successful registration can race an error callback without failing
        // open; the image coordinator owns recovery once this owner is bound.
        let initial = contexts
            .observe_read_only_head_by_id_allocated(image_id.to_vec())
            .map_err(head_errno)?;
        Self::open_with_observed(contexts, initial, HeadSource::V2, purpose, policy)
    }

    /// Shared writable-open construction after the head source is known. The
    /// source is the single format decision point: it selects the layout
    /// object-name width, the watched header object and the refresh
    /// observation; the per-call DATA dispatch below is format-agnostic.
    fn open_with_observed(
        mut contexts: RadosContextPair,
        initial: crate::rados_context::ImageHeadObservation,
        source: HeadSource,
        purpose: WritePurpose,
        policy: crate::rados_context::LockPolicy,
    ) -> Result<Self, OpenRefusal> {
        let image_id = &initial.image_id;
        let image = head_image_ref(image_id, Some(source));
        let migration_state = purpose.validate(&mut contexts, &image, &initial.head)?;
        let layout = head_layout(&initial.head, purpose)?;
        let layout = match source {
            HeadSource::Legacy => layout.with_legacy_object_names(),
            HeadSource::V2 => layout,
        };
        let (capabilities, read_only) =
            writer_state(purpose, initial.head.header().features, false)?;
        let parent_spec = initial.head.parent().cloned();
        contexts
            .bind_data_pool_for_header(initial.head.header())
            .map_err(context_errno)?;
        contexts.select_data_snapshot(0);
        let data_pool = contexts.data_pool_id();
        let discard_granularity = discard_granularity(&contexts, image_id)?;
        let discard_on_zeroed_write_same = discard_on_zeroed_write_same(&contexts, image_id)?;
        let watch = match source {
            HeadSource::V2 => contexts.watch_header(image_id),
            HeadSource::Legacy => contexts.watch_legacy_header(image_id),
        }
        .map_err(context_errno)?;
        watch
            .managed_owner()
            .initialize_data_gate(capabilities.exclusive_lock);
        watch.managed_owner().set_policy(policy);
        if capabilities.exclusive_lock {
            watch
                .managed_owner()
                .capture_blocklist(crate::rados_context::BlocklistSettings::load(
                    &contexts,
                    &crate::image_api::head_object_name(image_id)?,
                )?);
        }
        #[cfg(feature = "lab-diagnostics")]
        if LAB_OPEN_WATCH_LOSS.swap(false, std::sync::atomic::Ordering::AcqRel) {
            watch.inject_lab_transport_loss();
        }
        let observed = WatchedHeadObservation::initial(initial, &watch);
        let lane = contexts.new_write_lane(&watch).map_err(context_errno)?;
        Ok(Self {
            contexts,
            purpose,
            ownership: ImageOwner::default(),
            watch,
            lane,
            observed,
            migration_state,
            metadata_view: None,
            shrinking_layout: None,
            // Pre-registration metadata cannot authorize I/O across the gap.
            // Every admission must obtain a healthy watched observation first.
            refresh_required: true,
            map_refresh_required: false,
            layout: Arc::new(layout),
            data_pool,
            capabilities,
            read_only,
            read_only_mask_cleared: false,
            discard_granularity,
            discard_on_zeroed_write_same,
            config_refresh_required: false,
            parent_spec,
            cryptor: None,
            parent_cryptors: Vec::new(),
            #[cfg(feature = "experimental-aio")]
            read_admission: Arc::new(ReadAdmissionStore::new()),
            renamed_image_name: None,
            journal: JournalLifecycle::Closed,
            journal_replay: false,
            journal_policy: JournalAcquirePolicy::default(),
            journal_op: None,
            view_epoch: 0,
            parent_layers: None,
            snapshot_sizes: None,
            #[cfg(feature = "lab-diagnostics")]
            lab_validation_loss: 0,
        })
    }

    /// The layout for a refreshed head under this writer's head source: the
    /// legacy source emits the 12-hex format-1 object names, the v2 source the
    /// 16-hex ones.
    fn source_layout(&self, head: &HeadObservation) -> Result<ImageLayout, c_int> {
        let layout = head_layout(head, self.purpose).map_err(OpenRefusal::errno)?;
        Ok(match self.watch.head_source() {
            Some(HeadSource::Legacy) => layout.with_legacy_object_names(),
            _ => layout,
        })
    }

    /// Refresh the watched head after a notification, rejecting any policy
    /// or data-pool transition this writer cannot safely follow.
    pub fn refresh(&mut self) -> Result<(), c_int> {
        if self
            .ownership
            .mapped
            .as_mut()
            .is_some_and(|owner| owner.leases.map_access.take_metadata_dirty())
        {
            self.require_refresh();
        }
        let map_transition = (self.ownership.mapped.is_some()
            && self.layout.object_count() > rustyrbd::MAX_OBJECT_MAP_OBJECTS)
            || (self
                .ownership
                .header
                .as_ref()
                .is_some_and(|owner| owner.map == HeaderMap::Oversized)
                && (self.layout.object_count() <= rustyrbd::MAX_OBJECT_MAP_OBJECTS
                    || self.observed.observed.head.flags() & 1 == 0));
        if !self.refresh_required
            && !self.config_refresh_required
            && !map_transition
            && self.watch.generation() == self.observed.generation()
        {
            match self.watch.validate_generation(self.observed.generation()) {
                Ok(()) => return Ok(()),
                // This notification belongs to the next refresh generation,
                // rather than an application-visible query failure.
                Err(WatchedHeadError::Stale) => {}
                Err(error) => return Err(watched_errno(error)),
            }
        }
        self.refresh_observed()?;
        if self.ownership.mapped.is_some()
            && self.layout.object_count() > rustyrbd::MAX_OBJECT_MAP_OBJECTS
        {
            self.drop_oversized_map()?;
        }
        if self
            .ownership
            .header
            .as_ref()
            .is_some_and(|owner| owner.map == HeaderMap::Oversized)
            && self.layout.object_count() <= rustyrbd::MAX_OBJECT_MAP_OBJECTS
        {
            self.try_owner_map_geometry(MapGeometry::Current)
                .map_err(OwnerAcquireError::status)?;
        }
        if self
            .ownership
            .header
            .as_ref()
            .is_some_and(|owner| owner.map == HeaderMap::Oversized)
            && self.layout.object_count() > rustyrbd::MAX_OBJECT_MAP_OBJECTS
        {
            self.invalidate_oversized_header()?;
        }
        Ok(())
    }

    fn refresh_observed(&mut self) -> Result<(), c_int> {
        self.refresh_observed_inner(false)
    }

    /// Refresh the watched header but leave a committed image-config change
    /// pending until its required HeaderUpdate notification has succeeded.
    fn refresh_observed_header_only(&mut self) -> Result<(), c_int> {
        self.refresh_observed_inner(true)
    }

    fn refresh_observed_inner(&mut self, skip_config: bool) -> Result<(), c_int> {
        // A failed refresh keeps the cached head marked stale. The admission
        // needs no second withdrawal here: the edge that requested the refresh
        // withdrew it, and a refresh driven by a newer watch generation is
        // already unusable (its gate generation is stale).
        self.refresh_required = true;
        loop {
            let updated = match self.watch.observe_head(&mut self.contexts) {
                Ok(updated) => updated,
                // Each restart is driven by a delivered invalidation sequence;
                // provider failures remain errors, with no timer or retry cap.
                Err(WatchedHeadError::Stale) => continue,
                Err(error) => return Err(watched_errno(error)),
            };
            let image = head_image_ref(&updated.observed.image_id, self.watch.head_source());
            let migration_state =
                self.purpose
                    .validate(&mut self.contexts, &image, &updated.observed.head)?;
            let layout = self.source_layout(&updated.observed.head)?;
            let (capabilities, read_only) = writer_state(
                self.purpose,
                updated.observed.head.header().features,
                self.read_only_mask_cleared,
            )
            .map_err(OpenRefusal::errno)?;
            let pool = updated
                .observed
                .head
                .header()
                .data_pool(self.contexts.metadata_location().0)
                .map_err(|_| -libc::EIO)?;
            if pool != self.data_pool {
                return Err(-libc::EOPNOTSUPP);
            }
            match self.watch.validate_generation(updated.generation()) {
                Ok(()) => {}
                Err(WatchedHeadError::Stale) => continue,
                Err(error) => return Err(watched_errno(error)),
            }
            let reload_config = !skip_config
                && (self.config_refresh_required
                    || updated.generation() != self.observed.generation());
            // Stage effective options before installing any part of the new
            // observation. A provider failure leaves refresh_required set and
            // the old cached value unusable until a later refresh succeeds.
            if reload_config {
                refresh_cached_config(&mut self.discard_granularity, || {
                    discard_granularity(&self.contexts, &updated.observed.image_id)
                })?;
                refresh_cached_config(&mut self.discard_on_zeroed_write_same, || {
                    discard_on_zeroed_write_same(&self.contexts, &updated.observed.image_id)
                })?;
                self.config_refresh_required = false;
            }
            let previous = self.capabilities;
            self.read_only = read_only;
            if capabilities != previous {
                self.follow_lock_feature(capabilities, &updated.observed.image_id)?;
            }
            if let Some(owner) = &mut self.ownership.mapped {
                owner
                    .leases
                    .map_access
                    .observe_flags(updated.observed.head.flags());
            }
            self.parent_spec = updated.observed.head.parent().cloned();
            self.layout = Arc::new(layout);
            self.observed = updated;
            self.migration_state = migration_state;
            self.refresh_required = false;
            // One publication of the complete new head state: the epoch bump
            // and the read admission are a single edge, so a concurrent AIO
            // read never sees a new head with a superseded migration state.
            self.invalidate_views();
            // An object-map transition reconfigures the retained lock/map
            // state: a map newly present loads under the map lease while this
            // handle owns the lock; a map gone drops the map lease. A
            // non-owner handle retains nothing and loads nothing.
            if previous.object_map != capabilities.object_map {
                self.follow_object_map_feature(capabilities.object_map)?;
            }
            return Ok(());
        }
    }

    /// Install a committed exclusive-lock feature transition (see
    /// [`WriterCapabilities::from_features`] for the admitted sets).
    /// Enabling gates DATA behind ownership exactly as open does. Disabling
    /// releases a local owner through the managed release hook after its
    /// admitted write prefix drains; later writes need no lock.
    fn follow_lock_feature(
        &mut self,
        next: WriterCapabilities,
        image_id: &[u8],
    ) -> Result<(), c_int> {
        let managed = self.watch.managed_owner();
        if next.exclusive_lock {
            managed.capture_blocklist(crate::rados_context::BlocklistSettings::load(
                &self.contexts,
                &crate::image_api::head_object_name(image_id)?,
            )?);
        }
        let follow = managed.follow_lock_feature(next.exclusive_lock)?;
        self.capabilities = next;
        if follow == crate::rados_context::LockFeatureFollow::ReleaseDirectly {
            let status = self.release_owner();
            if status != 0 {
                return Err(status);
            }
        }
        Ok(())
    }

    /// Install a committed object-map feature transition on the retained
    /// ownership. Enabling loads the HEAD map under the map lease on a
    /// handle that already owns the lock; a handle without a retained owner
    /// loads nothing and acquires lock plus map on its next write as usual.
    /// Disabling drops the map lease and retains header ownership.
    fn follow_object_map_feature(&mut self, present: bool) -> Result<(), c_int> {
        match feature_refresh_action(
            self.ownership.header.is_some(),
            self.ownership.mapped.is_some(),
            present,
        ) {
            Some(FeatureRefreshAction::LoadMap) => {
                crate::image_owner::prepare_owner(self, true).map_err(OwnerAcquireError::status)?;
            }
            Some(FeatureRefreshAction::DropMap) => self.ownership.retain_header_only()?,
            None => {}
        }
        Ok(())
    }

    /// Complete the post-notify config refresh for local or forwarded
    /// metadata updates. The caller retains its image activity permit.
    pub(crate) fn refresh_after_metadata_notify(&mut self) -> Result<(), c_int> {
        if self.refresh_required
            || self.config_refresh_required
            || self.watch.generation() != self.observed.generation()
        {
            self.refresh_observed()
        } else {
            Ok(())
        }
    }

    /// Trim a flat HEAD tail while retaining earlier snapshot versions through
    /// the current SnapContext. Header size and notification are separate stages.
    fn trim_head_data(
        &mut self,
        permit: &WritePermit,
        old_size: u64,
        size: u64,
        mut progress: impl FnMut(u64, u64) -> c_int,
    ) -> Result<(), c_int> {
        let old_layout = (*self.layout).clone().with_image_size(old_size);
        let old_count = old_layout.object_count();
        let mut name = Vec::new();
        visit_trimmed_objects(&old_layout, size, |number, surviving_end| {
            self.trim_head_object(permit, number, surviving_end, &mut name)?;
            if surviving_end == 0 {
                let status = progress(old_count - number, old_count);
                if status < 0 {
                    return Err(status);
                }
            }
            Ok(())
        })
    }

    fn trim_head_object(
        &mut self,
        permit: &WritePermit,
        number: u64,
        surviving_end: u64,
        name: &mut Vec<u8>,
    ) -> Result<(), c_int> {
        self.layout.write_object_name(number, name);
        let object = CString::new(name.as_slice()).map_err(|_| -libc::EIO)?;
        // A partial surviving object needs its kept inherited prefix even
        // without child snapshots. Snapshot-owned objects additionally need
        // the old inherited baseline before either truncation or removal.
        // Copyup uses the old layout/overlap and blank SnapContext; the trim
        // below then captures that baseline under the real child SnapContext.
        if surviving_end != 0 || !self.observed.observed.head.snap_context().ids.is_empty() {
            self.materialize_clone_object(permit, number)?;
        }
        if self.object_map_available() {
            let state = self
                .ownership
                .mapped
                .as_ref()
                .and_then(|owner| owner.map.state(number));
            let prepare =
                surviving_end == 0 || state.is_some_and(|state| state != ObjectState::Nonexistent);
            if prepare {
                self.prepare_default_object(number)?;
            }
        }
        let retain_empty_head = surviving_end == 0
            && self.purpose == WritePurpose::NativeImport
            && self.migration_state != Some(crate::image_api::migration::MIGRATION_STATE_EXECUTED);
        let status = if retain_empty_head {
            // A missing migration destination object falls back to the source.
            // Keep an empty HEAD so later growth cannot resurrect trimmed data.
            self.lane.truncate_object(
                permit,
                &object,
                self.observed.observed.head.snap_context(),
                0,
            )
        } else if surviving_end == 0 {
            self.lane.mutate_object(
                permit,
                &object,
                self.observed.observed.head.snap_context(),
                SparseMutation::Remove,
                0,
                self.layout.object_size(),
            )
        } else {
            self.lane.truncate_object(
                permit,
                &object,
                self.observed.observed.head.snap_context(),
                surviving_end,
            )
        };
        if status != 0 {
            return Err(status);
        }
        if surviving_end == 0 && !retain_empty_head && self.object_map_available() {
            self.finish_default_remove(number)?;
        }
        Ok(())
    }

    /// Deep-copy's silent head selection changes only size/overlap. It must
    /// not trim data required by another version still being copied. Layout
    /// generic: striped destinations are set through the same plain header
    /// `set_size` class call as unstriped ones.
    pub(crate) fn set_copy_head_size(&mut self, size: u64) -> Result<(), c_int> {
        self.refresh()?;
        self.ensure_owner()?;
        if size != self.layout.image_size() {
            let permit = self
                .watch
                .admit_write(self.observed.generation())
                .map_err(watched_errno)?;
            let status = self.mutate_header(c"set_size", &size.to_le_bytes());
            drop(permit);
            if status != 0 {
                return Err(status);
            }
            self.refresh_observed()?;
        }
        Ok(())
    }

    /// Align the copy algorithm's writable map with its selected version.
    /// This is independent of the direct header-size mutation above.
    pub(crate) fn prepare_copy_map(&mut self) -> Result<(), c_int> {
        if self.capabilities.object_map {
            self.ensure_owner()?;
            if !self.object_map_available() {
                return Ok(());
            }
            let permit = self
                .watch
                .admit_write(self.observed.generation())
                .map_err(watched_errno)?;
            let count = self.layout.object_count();
            let previous = self
                .ownership
                .mapped
                .as_ref()
                .ok_or(-libc::EINVAL)?
                .map
                .object_count();
            self.map_refresh_required = true;
            if count < previous {
                // Inactive physical data is retained for the copy algorithm's
                // final trim. Its out-of-range map entries must first become
                // NONEXISTENT: the class correctly rejects shrinking live bits.
                let owner = self.ownership.mapped.as_mut().ok_or(-libc::EINVAL)?;
                let status =
                    owner.update(&self.watch, count..previous, ObjectState::Nonexistent, None);
                if status != 0 {
                    return Err(status);
                }
            }
            let status = self.resize_default_map(count);
            drop(permit);
            if status != 0 {
                return Err(status);
            }
            // Reloaded coverage may conservatively retain a physical tail when
            // a failed class resize has durably invalidated the map.
            self.map_refresh_required = false;
        }
        Ok(())
    }

    /// After copying all versions, discard HEAD data above the final size so
    /// later growth cannot expose an older copied snapshot's tail.
    pub(crate) fn finish_copy_data(&mut self, highest_extent: u64) -> Result<(), c_int> {
        self.refresh()?;
        self.ensure_owner()?;
        let size = self.layout.image_size();
        if highest_extent <= size {
            return Ok(());
        }
        let permit = self
            .watch
            .admit_write(self.observed.generation())
            .map_err(watched_errno)?;
        if self.object_map_available() {
            // The map is sized to the layout's stripe-set object count at the
            // highest copied extent, never ceil(extent / object_size).
            let status = self.resize_default_map(
                (*self.layout)
                    .clone()
                    .with_image_size(highest_extent)
                    .object_count(),
            );
            if status != 0 {
                return Err(status);
            }
        }
        let trimmed = self.trim_head_data(&permit, highest_extent, size, |_, _| 0);
        let map_status = if self.object_map_available() {
            self.resize_default_map(self.layout.object_count())
        } else {
            0
        };
        drop(permit);
        trimmed?;
        if map_status != 0 {
            return Err(map_status);
        }
        Ok(())
    }

    /// Change the flat head size after trimming all data that could become
    /// visible again on a later regrowth. Calls are serialized by the image
    /// handle. A failed trim leaves the old size in place; already trimmed
    /// objects can read as zeros, as with reference multi-object shrink.
    pub(crate) fn commit_resize(
        &mut self,
        size: u64,
        allow_shrink: bool,
        mut progress: impl FnMut(u64, u64) -> c_int,
    ) -> Result<CommittedUpdate, c_int> {
        let plan = self.prepare_resize(size, allow_shrink, None)?;
        let result = (|| {
            let crypto_tail = self.prepare_encrypted_shrink_tail(&plan)?;
            let old_count = plan.old_layout.object_count();
            let mut name = Vec::new();
            visit_trimmed_objects(&plan.old_layout, size, |number, surviving_end| {
                self.validate_resize(&plan)?;
                let physical_end = encrypted_trim_end(crypto_tail.as_ref(), number, surviving_end);
                self.trim_head_object(&plan.permit, number, physical_end, &mut name)?;
                if surviving_end == 0 {
                    let status = progress(old_count - number, old_count);
                    if status < 0 {
                        return Err(status);
                    }
                }
                Ok(())
            })?;
            self.finish_resize(plan)
        })();
        self.shrinking_layout = None;
        #[cfg(feature = "experimental-aio")]
        self.publish_read_admission();
        result
    }

    /// Serialize each DATA mutation while letting application callbacks query
    /// the image without recursively locking the writer. Accepted remote work
    /// validates its original epoch and never acquires a replacement owner.
    pub(crate) fn commit_retained_resize(
        writer: &std::sync::Mutex<Self>,
        size: u64,
        allow_shrink: bool,
        accepted_owner: Option<u64>,
        mut before_trim: impl FnMut(&mut Self, &ResizePlan) -> Result<(), c_int>,
        mut progress: impl FnMut(u64, u64) -> c_int,
    ) -> Result<CommittedUpdate, c_int> {
        let (plan, crypto_tail) = {
            let mut current = writer.lock().unwrap_or_else(|p| p.into_inner());
            let raw_size = size
                .checked_add(current.cryptor().map_or(0, |crypto| crypto.data_offset()))
                .ok_or(-libc::EOVERFLOW)?;
            let plan = current.prepare_resize(raw_size, allow_shrink, accepted_owner)?;
            let prepared = (|| {
                current.validate_resize(&plan)?;
                before_trim(&mut current, &plan)?;
                current.validate_resize(&plan)?;
                current.prepare_encrypted_shrink_tail(&plan)
            })();
            let crypto_tail = match prepared {
                Ok(tail) => tail,
                Err(error) => {
                    current.shrinking_layout = None;
                    return Err(error);
                }
            };
            // The operation starts before the object trim pre-work (D1).
            current.begin_journal_op(|operation_id| JournalEvent::Resize {
                operation_id,
                size: plan.size,
            })?;
            (plan, crypto_tail)
        };
        let result = (|| {
            let old_count = plan.old_layout.object_count();
            let mut name = Vec::new();
            visit_trimmed_objects(&plan.old_layout, plan.size, |number, surviving_end| {
                {
                    let mut current = writer.lock().unwrap_or_else(|p| p.into_inner());
                    current.validate_resize(&plan)?;
                    let physical_end =
                        encrypted_trim_end(crypto_tail.as_ref(), number, surviving_end);
                    current.trim_head_object(&plan.permit, number, physical_end, &mut name)?;
                }
                if surviving_end == 0 {
                    let status = progress(old_count - number, old_count);
                    if status < 0 {
                        return Err(status);
                    }
                }
                Ok(())
            })?;
            writer
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .finish_resize(plan)
        })();
        {
            let mut current = writer.lock().unwrap_or_else(|p| p.into_inner());
            let status = result
                .as_ref()
                .map_or_else(|errno| *errno, |update| update.mutation_status);
            current.finish_journal_op(status);
            current.shrinking_layout = None;
        }
        result
    }

    /// Preserve the encrypted block containing the new EOF and clear its
    /// discarded plaintext before trimming. Only objects retaining visible
    /// bytes are updated; wholly discarded objects are removed by the trim.
    fn prepare_encrypted_shrink_tail(
        &mut self,
        plan: &ResizePlan,
    ) -> Result<Option<(ImageLayout, u64)>, c_int> {
        let Some(cryptor) = self.cryptor.clone() else {
            return Ok(None);
        };
        if plan.size >= plan.old_layout.image_size() || plan.size <= cryptor.data_offset() {
            return Ok(None);
        }
        let logical_end = plan.size - cryptor.data_offset();
        let sector = cryptor.sector_size() as u64;
        if logical_end.is_multiple_of(sector) {
            return Ok(None);
        }
        let unit_start = logical_end / sector * sector;
        let unit_end = logical_end
            .checked_next_multiple_of(sector)
            .ok_or(-libc::EOVERFLOW)?;
        let raw_end = unit_end
            .checked_add(cryptor.data_offset())
            .ok_or(-libc::EOVERFLOW)?;
        let layout = plan
            .old_layout
            .as_ref()
            .clone()
            .with_image_size(raw_end.max(plan.old_layout.image_size()));
        let mut at = logical_end;
        while at < unit_end {
            let raw = at
                .checked_add(cryptor.data_offset())
                .ok_or(-libc::EOVERFLOW)?;
            let extent = layout.first_extent(raw, unit_end - at).ok_or(-libc::EIO)?;
            if plan
                .old_layout
                .object_prefix_end(extent.object_number, plan.size)
                != 0
            {
                self.validate_resize(plan)?;
                let zeros = vec![0; extent.length as usize];
                self.write_encrypted_partial_unit(
                    &cryptor,
                    unit_start,
                    at,
                    &zeros,
                    (&plan.permit, plan.generation, self.managed_owner().epoch()),
                )?;
            }
            at += extent.length;
        }
        Ok(Some((layout, raw_end)))
    }

    fn prepare_resize(
        &mut self,
        size: u64,
        allow_shrink: bool,
        accepted_owner: Option<u64>,
    ) -> Result<ResizePlan, c_int> {
        self.refresh()?;
        if self.operations_disabled() {
            return Err(-libc::EROFS);
        }
        if self.capabilities.object_map
            && (*self.layout).clone().with_image_size(size).object_count()
                > rustyrbd::MAX_OBJECT_MAP_OBJECTS
        {
            return Err(-libc::EINVAL);
        }
        // The stock async-request gate follows the object-map compatibility
        // check and precedes every ownership step (gate table `rbd_resize*`).
        self.refuse_read_only()?;
        if let Some(epoch) = accepted_owner {
            let managed = self.managed_owner();
            if managed.epoch() != epoch || managed.admin_admission() != Ok(true) {
                return Err(-crate::ERESTART);
            }
            self.check_admin_owner()?;
        } else {
            self.ensure_owner()?;
        }
        // Ownership acquisition can refresh a concurrently changed size.
        if size < self.layout.image_size() && !allow_shrink {
            return Err(-libc::EINVAL);
        }
        let generation = self.observed.generation();
        let permit = self.watch.admit_write(generation).map_err(watched_errno)?;
        let owner_epoch = accepted_owner.or_else(|| {
            self.capabilities
                .exclusive_lock
                .then(|| self.managed_owner().epoch())
        });
        self.validate_retained_admin(&permit, generation, accepted_owner)?;
        self.shrinking_layout = (size < self.layout.image_size())
            .then(|| Arc::new((*self.layout).clone().with_image_size(size)));
        #[cfg(feature = "experimental-aio")]
        self.publish_read_admission();
        Ok(ResizePlan {
            accepted_owner,
            size,
            old_layout: Arc::clone(&self.layout),
            permit,
            generation,
            owner_epoch,
        })
    }

    pub(crate) fn validate_resize(&mut self, plan: &ResizePlan) -> Result<(), c_int> {
        // Group rollback deliberately blocks new GENERAL requests while its
        // own accepted local resize runs. Only forwarded work requires current
        // GENERAL admission; both paths retain their original epoch and lease.
        self.validate_retained_admin(&plan.permit, plan.generation, plan.accepted_owner)?;
        if plan
            .owner_epoch
            .is_some_and(|epoch| self.managed_owner().epoch() != epoch)
        {
            return Err(-crate::ERESTART);
        }
        Ok(())
    }

    fn finish_resize(&mut self, plan: ResizePlan) -> Result<CommittedUpdate, c_int> {
        self.validate_resize(&plan)?;
        if plan.size == plan.old_layout.image_size() {
            return Ok(CommittedUpdate {
                mutation_status: 0,
                refresh_status: 0,
            });
        }
        if self.object_map_available() {
            let old_count = plan.old_layout.object_count();
            let new_count = (*plan.old_layout)
                .clone()
                .with_image_size(plan.size)
                .object_count();
            let status = self.resize_default_map(new_count);
            if status != 0 {
                let rollback = self.resize_default_map(old_count);
                return Err(if rollback == 0 { status } else { rollback });
            }
        }
        self.validate_resize(&plan)?;
        // The header commit is the only format-specific step: a format-1 head
        // writes the size field of `<name>.rbd` directly (spec "Resize": no
        // class call, no version assert); a format-2 head keeps the `set_size`
        // class call. The drain, block and trim above are shared.
        let status = match self.head_source() {
            Some(HeadSource::Legacy) => self.commit_legacy_resize_header(&plan),
            _ => self.mutate_header(c"set_size", &plan.size.to_le_bytes()),
        };
        if status != 0 {
            if self.object_map_available() {
                let rollback = self.resize_default_map(plan.old_layout.object_count());
                return Err(if rollback == 0 { status } else { rollback });
            }
            return Err(status);
        }
        drop(plan.permit);
        Ok(CommittedUpdate {
            mutation_status: 0,
            refresh_status: self.refresh_observed().map_or_else(|status| status, |()| 0),
        })
    }

    /// Commit a format-1 resize: the single header op is a plain WRITE of the
    /// little-endian image-size field at offset 80 of `<name>.rbd` (spec
    /// "Resize": no class call, no version assert). The header-object op
    /// carries an empty SnapContext. A failed write leaves the old size in
    /// place; the already trimmed data reads as zeros, as with the reference
    /// multi-object shrink.
    fn commit_legacy_resize_header(&mut self, plan: &ResizePlan) -> c_int {
        let mut bytes = self.observed.observed.image_id.clone();
        bytes.extend_from_slice(b".rbd");
        let Ok(object) = CString::new(bytes) else {
            return -libc::EINVAL;
        };
        let status = self.contexts.write_legacy_resize_header(&object, plan.size);
        if status == 0 {
            self.require_refresh();
        }
        status
    }

    fn read_layout(&self) -> &Arc<ImageLayout> {
        self.shrinking_layout.as_ref().unwrap_or(&self.layout)
    }

    /// Return coherent metadata while retaining serial ownership of its view.
    /// Metadata queries do not grant write authority: during recovery they use
    /// an independent read-only observation instead of waiting for ownership.
    pub fn current(&mut self) -> Result<(&HeadObservation, &ImageLayout), c_int> {
        #[cfg(feature = "lab-diagnostics")]
        if self.lab_validation_loss == 1 {
            self.lab_validation_loss = 0;
            self.watch.inject_lab_transport_loss();
        }
        if self.watch.loss_status() == 0 {
            #[cfg(feature = "lab-diagnostics")]
            if self.lab_validation_loss == 2 {
                self.lab_validation_loss = 0;
                self.watch.inject_lab_transport_loss();
            }
            match self.refresh() {
                Ok(()) => {
                    self.metadata_view = None;
                    return Ok((&self.observed.observed.head, self.read_layout()));
                }
                Err(status) if self.watch.loss_status() == 0 => return Err(status),
                // Loss can arrive after the initial liveness read. The watched
                // path is no longer usable for a metadata-only query; choose
                // the same independent view as an already-recorded loss.
                Err(_) => {}
            }
        }
        loop {
            let generation = self.watch.generation();
            if self
                .metadata_view
                .as_ref()
                .is_some_and(|view| view.0 == generation)
            {
                break;
            }
            let observed = self
                .contexts
                .observe_read_only_head_by_id_allocated(self.observed.observed.image_id.clone())
                .map_err(head_errno)?;
            let layout = ImageLayout::from_header_with_stripe(
                observed.head.header(),
                observed.head.stripe(),
            )
            .map_err(|_| -libc::EIO)?;
            if self.watch.generation() != generation {
                continue;
            }
            self.metadata_view = Some((generation, observed, layout));
        }
        let (_, observed, layout) = self.metadata_view.as_ref().ok_or(-libc::EIO)?;
        Ok((
            &observed.head,
            self.shrinking_layout.as_deref().unwrap_or(layout),
        ))
    }

    /// Publish the current head state for AIO reads. Every mutation a read
    /// depends on republishes: a refreshed observation, the installed cryptor,
    /// the migration state and the resize shrink target. A writer that still
    /// requires a refresh has no current state: the publication is withdrawn
    /// so the next read takes the writer mutex and refreshes.
    #[cfg(feature = "experimental-aio")]
    fn publish_read_admission(&self) {
        if self.refresh_required {
            self.read_admission.withdraw();
            return;
        }
        self.read_admission.publish(ReadAdmission {
            version: 0,
            generation: self.observed.generation(),
            view_epoch: self.view_epoch,
            layered: self.has_parent(),
            layout: Arc::clone(self.read_layout()),
            cryptor: self.cryptor.clone(),
            io: self.contexts.data_handle(),
            rados: self.contexts.aio_fns(),
            migration_state: self.migration_state,
            gate: self.watch.read_gate(),
        });
    }

    /// The published read admission store: the image handle keeps it so an
    /// AIO read can admit itself without this writer's mutex.
    #[cfg(feature = "experimental-aio")]
    pub(crate) fn read_admission(&self) -> Arc<ReadAdmissionStore> {
        Arc::clone(&self.read_admission)
    }

    /// Pin a watched head layout and data ioctx for an asynchronous read.
    /// The permit defers metadata notification ACK until the data read ends;
    /// the AIO engine releases it before invoking the user callback.
    #[cfg(feature = "experimental-aio")]
    pub(crate) fn admit_aio_read(&mut self) -> Result<WatchedReadAdmission, c_int> {
        if self.refresh_required || self.watch.generation() != self.observed.generation() {
            self.refresh()?;
        }
        let permit = self
            .watch
            .admit_io(self.observed.generation())
            .map_err(watched_errno)?;
        let admission = WatchedReadAdmission {
            cryptor: self.cryptor.clone(),
            layout: Arc::clone(self.read_layout()),
            io: self.contexts.data_handle(),
            rados: self.contexts.aio_fns(),
            migration_state: self.migration_state,
            layered: self.has_parent(),
            view_epoch: self.view_epoch,
            permit,
        };
        self.publish_read_admission();
        Ok(admission)
    }

    /// Read a clipped head range into `data`, decrypting through the installed
    /// LUKS cryptor when present. Unaligned reads decrypt the enclosing crypto
    /// units and return only the requested logical bytes.
    pub fn read(&mut self, offset: u64, data: &mut [u8]) -> Result<usize, c_int> {
        let cryptor = self.cryptor.clone();
        match cryptor {
            Some(cryptor) => {
                let sector = cryptor.sector_size() as u64;
                if data.is_empty() {
                    return Ok(0);
                }
                let size = self.logical_size()?;
                if offset >= size {
                    return Err(-libc::EINVAL);
                }
                let accepted = data.len().min((size - offset) as usize);
                let start = offset / sector * sector;
                let end = offset
                    .checked_add(accepted as u64)
                    .and_then(|end| end.checked_next_multiple_of(sector))
                    .ok_or(-libc::EOVERFLOW)?;
                if start == offset && end - offset == accepted as u64 {
                    return self.read_data(
                        cryptor.raw_offset(offset).map_err(|_| -libc::EOVERFLOW)?,
                        offset,
                        &mut data[..accepted],
                        Some(&cryptor),
                    );
                }
                let mut aligned = Vec::new();
                aligned
                    .try_reserve_exact((end - start) as usize)
                    .map_err(|_| -libc::ENOMEM)?;
                aligned.resize((end - start) as usize, 0);
                let read = self.read_data(
                    cryptor.raw_offset(start).map_err(|_| -libc::EOVERFLOW)?,
                    start,
                    &mut aligned,
                    Some(&cryptor),
                )?;
                if read != aligned.len() {
                    return Err(-libc::EIO);
                }
                let skip = (offset - start) as usize;
                data[..accepted].copy_from_slice(&aligned[skip..skip + accepted]);
                Ok(accepted)
            }
            None => self.read_data(offset, offset, data, None),
        }
    }

    /// The object-extent read loop. `raw_offset` is the on-disk start;
    /// `logical_offset` is the logical start used for the XTS sector. `cryptor`
    /// decrypts each read extent in place when present.
    fn read_data(
        &mut self,
        raw_offset: u64,
        logical_offset: u64,
        data: &mut [u8],
        cryptor: Option<&rustyrbd::luks::Cryptor>,
    ) -> Result<usize, c_int> {
        if data.is_empty() {
            return Ok(0);
        }
        self.refresh()?;
        let plan = if self.parent_spec.is_some()
            && self.observed.observed.head.parent_overlap().unwrap_or(0) > 0
        {
            Some(self.flatten_plan()?)
        } else {
            None
        };
        let _permit = self
            .watch
            .admit_io(self.observed.generation())
            .map_err(watched_errno)?;
        let size = self.read_layout().image_size();
        if raw_offset >= size {
            return Err(-libc::EINVAL);
        }
        let requested_end = raw_offset
            .checked_add(data.len() as u64)
            .ok_or(-libc::EOVERFLOW)?;
        let extended = (cryptor.is_some() && requested_end > size).then(|| {
            Arc::new(
                self.read_layout()
                    .as_ref()
                    .clone()
                    .with_image_size(requested_end),
            )
        });
        let layout = extended.unwrap_or_else(|| Arc::clone(self.read_layout()));
        let accepted = data
            .len()
            .min((layout.image_size() - raw_offset).min(usize::MAX as u64) as usize);
        if accepted > isize::MAX as usize {
            return Err(-libc::EOVERFLOW);
        }
        if accepted == 0 {
            return Ok(0);
        }
        let mut cursor = 0usize;
        let mut name = Vec::new();
        while cursor < accepted {
            let raw = raw_offset + cursor as u64;
            let limit = cryptor.map_or(i32::MAX as usize, |crypto| {
                (i32::MAX as usize / crypto.sector_size()) * crypto.sector_size()
            });
            let extent = layout
                .first_extent(raw, (accepted - cursor).min(limit) as u64)
                .ok_or(-libc::EIO)?;
            self.layout
                .write_object_name(extent.object_number, &mut name);
            let object = CString::new(name.as_slice()).map_err(|_| -libc::EIO)?;
            let end = cursor + extent.length as usize;
            let slice = &mut data[cursor..end];
            #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
            if let Some(cryptor) = cryptor {
                match self.contexts.read_sparse_data_object(
                    &object,
                    slice.len(),
                    extent.object_offset,
                ) {
                    Ok(reply) => crate::rados_context::sparse_read::decrypt_reply(
                        reply,
                        extent.object_offset,
                        logical_offset + cursor as u64,
                        slice,
                        cryptor,
                    )?,
                    Err(status) if status == -libc::ENOENT => {
                        slice.fill(0);
                        if let Some(plan) = &plan {
                            Self::read_parent_span(plan, logical_offset + cursor as u64, slice)?;
                        }
                    }
                    Err(status) => return Err(status),
                }
                cursor = end;
                continue;
            }
            let status = unsafe {
                self.contexts.read_data_object(
                    object.as_ptr(),
                    slice.as_mut_ptr().cast(),
                    slice.len(),
                    extent.object_offset,
                )
            };
            if status == -libc::ENOENT {
                slice.fill(0);
                if let Some(plan) = &plan {
                    // The parent has its own payload offset and key. Resolve
                    // inherited bytes in application coordinates before that
                    // layer maps them to its raw DATA objects.
                    Self::read_parent_span(plan, logical_offset + cursor as u64, slice)?;
                }
            } else if status < 0 {
                return Err(status);
            } else if status as usize > slice.len() {
                return Err(-libc::EIO);
            } else {
                slice[status as usize..].fill(0);
            }
            if let Some(cryptor) = cryptor
                && status > 0
            {
                let allocated = status as usize;
                if !allocated.is_multiple_of(16) {
                    return Err(-libc::EIO);
                }
                cryptor
                    .crypt_blocks(
                        &mut slice[..allocated],
                        logical_offset + cursor as u64,
                        true,
                    )
                    .map_err(|_| -libc::EIO)?;
            }
            cursor = end;
        }
        Ok(accepted)
    }

    /// Write a clipped image range using one admitted watch generation and
    /// its complete SnapContext. An error after submission can mean that a
    /// prefix reached the cluster; callers must not infer no-write from it.
    pub fn write(&mut self, offset: u64, data: &[u8]) -> Result<usize, c_int> {
        self.write_vectored(offset, &[data])
    }

    /// Write concatenated source fragments without flattening their payloads.
    /// One watch permit and SnapContext cover every submitted fragment. When a
    /// LUKS cryptor is installed the fragments are concatenated, encrypted,
    /// and written at the shifted raw offset. Partial crypto units preserve
    /// their untouched bytes under the same retained DATA authority.
    pub fn write_vectored(&mut self, offset: u64, fragments: &[&[u8]]) -> Result<usize, c_int> {
        let mut total = 0usize;
        for fragment in fragments {
            total = total.checked_add(fragment.len()).ok_or(-libc::EOVERFLOW)?;
        }
        if total == 0 {
            return Ok(0);
        }
        self.refuse_encrypted_journal_data()?;
        let cryptor = self.cryptor.clone();
        match cryptor {
            Some(cryptor) => self.write_encrypted_staged(&cryptor, offset, total, |plaintext| {
                let mut cursor = 0;
                for fragment in fragments {
                    let count = fragment.len().min(plaintext.len() - cursor);
                    plaintext[cursor..cursor + count].copy_from_slice(&fragment[..count]);
                    cursor += count;
                    if cursor == plaintext.len() {
                        break;
                    }
                }
            }),
            None => self.write_raw_data(offset, fragments),
        }
    }

    /// Write `total` plaintext bytes at logical `offset` on an encrypted head.
    /// Partial crypto units at either end keep their untouched bytes under the
    /// same retained DATA authority. `stage` fills the accepted plaintext range
    /// directly inside the one buffer that is then encrypted in place and
    /// written, so no second staging copy exists.
    fn write_encrypted_staged(
        &mut self,
        cryptor: &rustyrbd::luks::Cryptor,
        offset: u64,
        total: usize,
        stage: impl FnOnce(&mut [u8]),
    ) -> Result<usize, c_int> {
        let sector = cryptor.sector_size() as u64;
        let size = self.logical_size()?;
        if offset >= size {
            return Err(-libc::EINVAL);
        }
        encrypted_stripe_refused(&self.layout, sector)?;
        self.ensure_data_owner()?;
        let size = self.logical_size()?;
        if offset >= size {
            return Err(-libc::EINVAL);
        }
        let accepted = total.min((size - offset).min(usize::MAX as u64) as usize);
        if accepted > isize::MAX as usize {
            return Err(-libc::EOVERFLOW);
        }
        let end = offset
            .checked_add(accepted as u64)
            .ok_or(-libc::EOVERFLOW)?;
        let start = offset / sector * sector;
        end.checked_next_multiple_of(sector)
            .ok_or(-libc::EOVERFLOW)?;
        let generation = self.observed.generation();
        let epoch = self.managed_owner().epoch();
        let permit = self.watch.admit_write(generation).map_err(watched_errno)?;
        let mut plaintext = Vec::new();
        plaintext
            .try_reserve_exact(accepted)
            .map_err(|_| -libc::ENOMEM)?;
        plaintext.resize(accepted, 0);
        stage(&mut plaintext);
        let mut cursor = 0usize;
        if start != offset {
            let count = ((start + sector - offset) as usize).min(accepted);
            self.write_encrypted_partial_unit(
                cryptor,
                start,
                offset,
                &plaintext[..count],
                (&permit, generation, epoch),
            )?;
            cursor += count;
        }
        let remaining = accepted - cursor;
        let full = remaining / sector as usize * sector as usize;
        if full != 0 {
            let logical = offset + cursor as u64;
            let ciphertext = &mut plaintext[cursor..cursor + full];
            cryptor
                .encrypt(ciphertext, logical)
                .map_err(|_| -libc::EIO)?;
            let raw = logical
                .checked_add(cryptor.data_offset())
                .ok_or(-libc::EOVERFLOW)?;
            if self.write_raw_data_admitted(
                raw,
                &[ciphertext],
                full,
                &permit,
                (generation, epoch),
                &UNJOURNALED_GRANT,
            )? != full
            {
                return Err(-libc::EIO);
            }
            cursor += full;
        }
        if cursor < accepted {
            let logical = offset + cursor as u64;
            self.write_encrypted_partial_unit(
                cryptor,
                logical,
                logical,
                &plaintext[cursor..],
                (&permit, generation, epoch),
            )?;
        }
        Ok(accepted)
    }

    /// Commit each object fragment of a partially modified crypto unit over
    /// the exact version read. A competing update restarts that fragment.
    fn write_encrypted_partial_unit(
        &mut self,
        cryptor: &rustyrbd::luks::Cryptor,
        unit_start: u64,
        patch_start: u64,
        patch: &[u8],
        admitted: (&WritePermit, u64, u64),
    ) -> Result<(), c_int> {
        let (permit, generation, epoch) = admitted;
        let sector = cryptor.sector_size() as u64;
        let unit_end = unit_start.checked_add(sector).ok_or(-libc::EOVERFLOW)?;
        let raw_end = unit_end
            .checked_add(cryptor.data_offset())
            .ok_or(-libc::EOVERFLOW)?;
        let extended = (raw_end > self.layout.image_size())
            .then(|| Arc::new(self.layout.as_ref().clone().with_image_size(raw_end)));
        let layout = extended.unwrap_or_else(|| Arc::clone(&self.layout));
        let patch_end = patch_start
            .checked_add(patch.len() as u64)
            .ok_or(-libc::EOVERFLOW)?;
        let mut logical = unit_start;
        let mut name = Vec::new();
        while logical < unit_end {
            let raw = logical
                .checked_add(cryptor.data_offset())
                .ok_or(-libc::EOVERFLOW)?;
            let extent = layout
                .first_extent(raw, unit_end - logical)
                .ok_or(-libc::EIO)?;
            let fragment_end = logical.checked_add(extent.length).ok_or(-libc::EOVERFLOW)?;
            let change_start = logical.max(patch_start);
            let change_end = fragment_end.min(patch_end);
            if change_start >= change_end {
                logical = fragment_end;
                continue;
            }
            if !logical.is_multiple_of(16) || !extent.length.is_multiple_of(16) {
                return Err(-libc::EIO);
            }
            self.layout
                .write_object_name(extent.object_number, &mut name);
            let object = CString::new(name.as_slice()).map_err(|_| -libc::EIO)?;
            self.validate_retained_data(permit, generation, epoch)?;
            self.materialize_clone_object(permit, extent.object_number)?;
            self.prepare_owned_default_object(extent.object_number)?;
            let mut buffer = vec![0; extent.length as usize];
            let mut copyup_tried = false;
            loop {
                self.validate_retained_data(permit, generation, epoch)?;
                #[cfg(not(all(
                    target_os = "linux",
                    target_env = "gnu",
                    target_pointer_width = "64"
                )))]
                let observed =
                    self.lane
                        .read_object_versioned(&object, &mut buffer, extent.object_offset)?;
                #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
                let observed = self.lane.read_sparse_object_versioned(
                    &self.contexts,
                    &object,
                    buffer.len(),
                    extent.object_offset,
                )?;
                if copyup_wanted(
                    observed.is_none(),
                    self.object_inherits(extent.object_number),
                    copyup_tried,
                ) {
                    self.materialize_clone_object(permit, extent.object_number)?;
                    copyup_tried = true;
                    continue;
                }
                #[cfg(not(all(
                    target_os = "linux",
                    target_env = "gnu",
                    target_pointer_width = "64"
                )))]
                let version = {
                    let returned = observed.map_or(0, |(length, _)| length);
                    if !returned.is_multiple_of(16) {
                        return Err(-libc::EIO);
                    }
                    cryptor
                        .crypt_blocks(&mut buffer[..returned], logical, true)
                        .map_err(|_| -libc::EIO)?;
                    buffer[returned..].fill(0);
                    observed.map(|(_, version)| version)
                };
                #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
                let version = match observed {
                    Some((reply, version)) => {
                        crate::rados_context::sparse_read::decrypt_reply(
                            reply,
                            extent.object_offset,
                            logical,
                            &mut buffer,
                            cryptor,
                        )?;
                        Some(version)
                    }
                    None => {
                        buffer.fill(0);
                        None
                    }
                };
                #[cfg(feature = "lab-diagnostics")]
                run_lab_crypto_rmw_hook();
                let dst = (change_start - logical) as usize;
                let src = (change_start - patch_start) as usize;
                let length = (change_end - change_start) as usize;
                buffer[dst..dst + length].copy_from_slice(&patch[src..src + length]);
                cryptor
                    .crypt_blocks(&mut buffer, logical, false)
                    .map_err(|_| -libc::EIO)?;
                self.validate_retained_data(permit, generation, epoch)?;
                if self.lane.write_object_if_unchanged(
                    permit,
                    &object,
                    self.observed.observed.head.snap_context(),
                    &buffer,
                    extent.object_offset,
                    version,
                )? {
                    break;
                }
                copyup_tried = false;
            }
            self.validate_retained_data(permit, generation, epoch)?;
            self.finish_default_object(extent.object_number)?;
            logical = fragment_end;
        }
        Ok(())
    }

    /// Write raw (unencrypted, unshifted) fragments at `offset`. Used for LUKS
    /// header I/O, which lives in the reserved `[0, data_offset)` region.
    pub fn write_raw(&mut self, offset: u64, data: &[u8]) -> Result<usize, c_int> {
        self.write_raw_data(offset, &[data])
    }

    /// The object-extent write loop at raw `offset`. The fragments are written
    /// as-is (no encryption); the caller encrypts beforehand when needed.
    fn write_raw_data(&mut self, offset: u64, fragments: &[&[u8]]) -> Result<usize, c_int> {
        let mut total = 0usize;
        for fragment in fragments {
            total = total.checked_add(fragment.len()).ok_or(-libc::EOVERFLOW)?;
        }
        if total == 0 {
            return Ok(0);
        }
        if self.refresh_required || self.watch.generation() != self.observed.generation() {
            self.refresh()?;
        }
        if offset >= self.layout.image_size() {
            return Err(-libc::EINVAL);
        }
        self.ensure_data_owner()?;
        let permit = self
            .watch
            .admit_write(self.observed.generation())
            .map_err(watched_errno)?;
        let size = self.layout.image_size();
        let accepted = total.min((size - offset).min(usize::MAX as u64) as usize);
        if self.capabilities.journaling {
            let grant = self.admit_write_extents(offset, fragments, accepted)?;
            let result = self.write_raw_data_admitted(
                offset,
                fragments,
                accepted,
                &permit,
                (self.observed.generation(), self.managed_owner().epoch()),
                &grant,
            );
            self.complete_journal(grant, result.as_ref().map_or_else(|errno| *errno, |_| 0));
            result
        } else {
            self.write_raw_data_admitted(
                offset,
                fragments,
                accepted,
                &permit,
                (self.observed.generation(), self.managed_owner().epoch()),
                &UNJOURNALED_GRANT,
            )
        }
    }

    /// Admit one write request after ownership and size clipping: one Write
    /// event group per object extent (only while a journal session is open),
    /// appended durably before the first object dispatch (spec hook 4).
    fn admit_write_extents(
        &mut self,
        offset: u64,
        fragments: &[&[u8]],
        accepted: usize,
    ) -> Result<DataGrant, c_int> {
        let journaled = journal_admission(
            matches!(self.journal, JournalLifecycle::Open(_)),
            self.journal_replay,
        )?;
        if !journaled {
            return Ok(DataGrant::unjournaled());
        }
        // One Write event group per object extent, like the data write. The
        // event payload is flat, so an extent covered by several application
        // fragments is joined once; a single-piece extent borrows directly.
        let mut extents: Vec<std::borrow::Cow<'_, [u8]>> = Vec::new();
        let mut position = (0usize, 0usize);
        let mut pieces = Vec::new();
        let mut cursor = 0usize;
        while cursor < accepted {
            let extent = self
                .layout
                .first_extent(offset + cursor as u64, (accepted - cursor) as u64)
                .ok_or(-libc::EIO)?;
            if !take_pieces(
                fragments,
                &mut position,
                extent.length as usize,
                &mut pieces,
            ) {
                return Err(-libc::EINVAL);
            }
            extents.push(match pieces.as_slice() {
                [piece] => std::borrow::Cow::Borrowed(*piece),
                _ => std::borrow::Cow::Owned(pieces.concat()),
            });
            cursor += extent.length as usize;
        }
        let JournalLifecycle::Open(session) = &mut self.journal else {
            return Err(-libc::EROFS);
        };
        let mut events = Vec::new();
        let mut at = offset;
        for data in &extents {
            events.extend(session.write_events(at, data));
            at += data.len() as u64;
        }
        session.admit(&events)
    }

    /// Admit one single-event DATA request (discard, write-same,
    /// compare-and-write). Called only from the journaling branch.
    fn admit_journal<'a>(
        &mut self,
        event: impl FnOnce() -> JournalEvent<'a>,
    ) -> Result<DataGrant, c_int> {
        let journaled = journal_admission(
            matches!(self.journal, JournalLifecycle::Open(_)),
            self.journal_replay,
        )?;
        if !journaled {
            return Ok(DataGrant::unjournaled());
        }
        let JournalLifecycle::Open(session) = &mut self.journal else {
            return Err(-libc::EROFS);
        };
        let event = event();
        session.admit(std::slice::from_ref(&event))
    }

    /// Variant R (WP-9 OPEN-1): an encrypted DATA write on a journaled image is
    /// refused. One check per public DATA entry point (spec ffi-journal-io
    /// "Required croit behaviour").
    fn refuse_encrypted_journal_data(&self) -> Result<(), c_int> {
        if encrypted_journal_data_refused(self.cryptor.is_some(), self.capabilities.journaling) {
            return Err(-libc::EOPNOTSUPP);
        }
        Ok(())
    }

    /// An unjournaled grant for a raw-header write. The encrypted DATA paths
    /// are unreachable on a journaling image (they return `-EOPNOTSUPP`), and
    /// this refuses rather than writing unjournaled if that ever changes.
    fn unjournaled_grant(&self) -> Result<DataGrant, c_int> {
        if self.journal_replay || !self.capabilities.journaling {
            Ok(DataGrant::unjournaled())
        } else {
            Err(-libc::EOPNOTSUPP)
        }
    }

    /// Complete the journal record of one admitted request with its data
    /// result; a journal error never changes the result.
    fn complete_journal(&mut self, grant: DataGrant, status: c_int) {
        if let JournalLifecycle::Open(session) = &mut self.journal {
            session.complete(grant, status);
        }
    }

    /// The user-flush journal event (spec hook 6): append the empty Flush
    /// event and wait for its durability. Internal flushes never call it.
    pub(crate) fn flush_journal(&mut self) -> c_int {
        match &mut self.journal {
            JournalLifecycle::Open(session) => {
                session.flush_event().map_or_else(|errno| errno, |()| 0)
            }
            JournalLifecycle::Closed | JournalLifecycle::Opening => 0,
        }
    }

    /// Begin one journaled owner operation (spec "Op events", hook 7).
    ///
    /// The start event is appended before any pre-work of the operation; the
    /// session stays open, so DATA admitted while the operation runs is
    /// journaled in order between the start and the finish. During replay no
    /// ticket is created and nothing is appended.
    fn begin_journal_op<'a>(
        &mut self,
        start: impl FnOnce(u64) -> JournalEvent<'a>,
    ) -> Result<(), c_int> {
        if self.journal_replay {
            return Ok(());
        }
        if self.journal_op.is_some() {
            // Operations are serialized by the image activity; a second one
            // cannot share the journal's single in-progress slot.
            return Err(-libc::EBUSY);
        }
        let JournalLifecycle::Open(session) = &mut self.journal else {
            // An operation on a JOURNALING image never runs unjournaled; a
            // closed session means the owner (and its journal) is not ready.
            return if self.capabilities.journaling {
                Err(-libc::EROFS)
            } else {
                Ok(())
            };
        };
        let op = session.begin_op(start)?;
        self.journal_op = Some(op);
        Ok(())
    }

    /// Finish the in-progress journaled operation with its result.
    fn finish_journal_op(&mut self, status: c_int) {
        let Some(op) = self.journal_op.take() else {
            return;
        };
        match &mut self.journal {
            JournalLifecycle::Open(session) => {
                // A failed append/persist leaves the durable start without a
                // finish; the next acquisition re-executes the operation.
                let _ = session.finish_op(op, status);
            }
            JournalLifecycle::Closed | JournalLifecycle::Opening => {
                diag!("WARNING RBD journal operation finish without an open session");
            }
        }
    }

    /// Whether this write may allocate absent objects on the pipelined path:
    /// a valid object map, a flat head and a map size the image can address
    /// (the reference's allocation preconditions). With a parent the object
    /// may need a copy-up, which stays on the serial path (`parent_spec` is
    /// set for clones and for a head that still carries parent overlap).
    #[cfg(feature = "experimental-aio")]
    fn allocation_allowed(&self) -> bool {
        let Some(owner) = &self.ownership.mapped else {
            return false;
        };
        allocation_candidate(
            owner.leases.map_access.shortcuts_valid(),
            self.parent_spec.is_none(),
            self.layout.object_count(),
        )
    }

    /// Admission of a pipelined DATA write (adr 0532): Some(permit) when the
    /// write can be submitted without waiting for earlier writes. Decided
    /// from local state only, without a RADOS round trip: unencrypted head,
    /// current metadata and watch generation, no migration guard or pending
    /// shrink, an in-range offset, a prepared owner when the image has the
    /// exclusive-lock feature, and per target object neither a parent
    /// copy-up nor an object-map transition beyond an allocation or a
    /// fast-diff clean marker ([`pipelined_map_action`]). Everything else
    /// takes the serial path, which refreshes, acquires and updates.
    ///
    /// `offset` is the application's logical offset; the returned raw offset
    /// is the on-disk start of the write ([`Self::raw_offset`]: an encrypted
    /// head's ciphertext begins at its LUKS data offset) that
    /// [`Self::submit_pipelined_write`] submits to. An offset that cannot be
    /// placed stays on the serial path too.
    ///
    /// A write that touches fast-diff `EXISTS_CLEAN` objects clears their
    /// clean marker here, before any data op of the write, with one
    /// conditional class update per contiguous run: the same pre-write order
    /// stock uses. A refused update keeps the write on the serial path
    /// instead of trusting the in-memory map.
    #[cfg(feature = "experimental-aio")]
    pub(crate) fn pipelined_write_permit(
        &mut self,
        offset: u64,
        length: u64,
    ) -> Option<(WritePermit, u64)> {
        let size = self.layout.image_size();
        // An encrypted head pipelines only a whole-data-unit range inside the
        // logical payload: its ciphertext is staged here and submitted like
        // plain data. A partial unit is a read-modify-write and stays serial.
        let pipelineable = match self.cryptor.as_deref() {
            Some(cryptor) => encrypted_chunk_pipelineable(&self.layout, cryptor, offset, length),
            None => true,
        };
        let raw = self.raw_offset(offset).ok()?;
        if length == 0
            || raw >= size
            || !pipelineable
            // A read-only image takes the serial path, whose admission refuses
            // `-EROFS` after its clip checks.
            || self.read_only
            // v1: journaled DATA runs on the serial writer; no pipelined
            // permit while JOURNALING is set (the session cannot be open
            // without the feature).
            || self.capabilities.journaling
            || self.migration_state.is_some()
            || self.lane.migration_guarded()
            || self.shrinking_layout.is_some()
            || self.refresh_required
            || self.map_refresh_required
            || self.watch.generation() != self.observed.generation()
            || self.ownership.failed.is_some()
            || self.watch.owner_failure().is_some()
        {
            return None;
        }
        if self.capabilities.exclusive_lock {
            let prepared = if self.capabilities.object_map {
                self.ownership.mapped.is_some()
                    && self.layout.object_count() <= rustyrbd::MAX_OBJECT_MAP_OBJECTS
            } else {
                self.ownership.header.is_some()
            };
            if !prepared {
                return None;
            }
        }
        let end = raw.saturating_add(length).min(size);
        let allocation_allowed = self.allocation_allowed();
        let mut clean = Vec::new();
        let mut at = raw;
        while at < end {
            let extent = self.layout.first_extent(at, end - at)?;
            if extent.length == 0 || self.object_inherits(extent.object_number) {
                return None;
            }
            if let Some(owner) = &self.ownership.mapped {
                let state = owner.map.state(extent.object_number)?;
                if pipelined_map_action(state, allocation_allowed)? == PipelinedMapAction::Clean {
                    clean.push(extent.object_number);
                }
            }
            at += extent.length;
        }
        clean.sort_unstable();
        clean.dedup();
        for run in clean.chunk_by(|object, next| *next == object + 1) {
            self.prepare_owned_clean_range(run[0]..run[run.len() - 1] + 1)
                .ok()?;
        }
        // admit_io checks generation and recorded watch loss without a
        // provider call; check_generation adds owner epoch and owner phase.
        let generation = self.observed.generation();
        let permit = self.watch.admit_io(generation).ok()?;
        permit.check_generation(generation).ok()?;
        Some((permit, raw))
    }

    /// The installed cryptor handle, shared with a staged pipelined write.
    #[cfg(feature = "experimental-aio")]
    pub(crate) fn cryptor_handle(&self) -> Option<Arc<rustyrbd::luks::Cryptor>> {
        self.cryptor.clone()
    }

    /// Stage the ciphertext of a sector-aligned encrypted write for the
    /// pipelined path: the plaintext fragments joined once and encrypted in
    /// place with the logical offset. The provider copies the returned bytes
    /// at submission, so the buffer is released right after
    /// [`Self::submit_pipelined_write`] returns.
    #[cfg(feature = "experimental-aio")]
    pub(crate) fn stage_pipelined_ciphertext(
        &self,
        offset: u64,
        fragments: &[&[u8]],
    ) -> Result<Vec<u8>, c_int> {
        let cryptor = self.cryptor.as_deref().ok_or(-libc::EINVAL)?;
        let total = fragments
            .iter()
            .try_fold(0usize, |sum, fragment| sum.checked_add(fragment.len()));
        let mut ciphertext = Vec::new();
        ciphertext
            .try_reserve_exact(total.ok_or(-libc::EOVERFLOW)?)
            .map_err(|_| -libc::ENOMEM)?;
        for fragment in fragments {
            ciphertext.extend_from_slice(fragment);
        }
        cryptor
            .encrypt(&mut ciphertext, offset)
            .map_err(|_| -libc::EINVAL)?;
        Ok(ciphertext)
    }

    /// Submit a write admitted by [`Self::pipelined_write_permit`]: one
    /// asynchronous object write per object extent (the fragments covering it
    /// form one gather list), issued in image order while
    /// the caller holds this writer's mutex, so writes to one object reach
    /// RADOS in ticket order. The write is clipped at the image end like the
    /// serial path. `raw` is the on-disk start of the write
    /// ([`Self::raw_offset`]: an encrypted head's ciphertext begins at its
    /// LUKS data offset, the logical offset only keys it). `done` runs once,
    /// after the last object write completed
    /// and the watch permit was released, with the first error or zero; an
    /// error can follow a prefix that reached the cluster.
    ///
    /// # Safety
    /// Every fragment stays valid and unchanged until `done` runs.
    ///
    /// The provider copies each fragment at submission (`rados_aio_write`
    /// ABI), so once this returns the data is owned by the RADOS client: that
    /// is what makes an early acknowledgement of `early` writes safe. The
    /// caller claims it with [`WriteFanout::try_early_ack`] on the returned
    /// fanout, after releasing this writer's mutex.
    #[cfg(feature = "experimental-aio")]
    pub(crate) unsafe fn submit_pipelined_write(
        &mut self,
        permit: WritePermit,
        raw: u64,
        fragments: &[&[u8]],
        writer: Arc<std::sync::Mutex<FlatImageWriter>>,
        early: bool,
        done: crate::pipelined_write::WriteDone,
    ) -> Arc<crate::pipelined_write::WriteFanout> {
        use crate::pipelined_write::{WriteFanout, object_write_done};
        let aio = self.contexts.aio_fns();
        let fanout = WriteFanout::new(aio, early);
        let size = self.layout.image_size();
        let total = fragments
            .iter()
            .fold(0usize, |sum, fragment| sum.saturating_add(fragment.len()));
        let accepted = total.min(size.saturating_sub(raw).min(usize::MAX as u64) as usize);
        let mut status = 0;
        let mut cursor = 0usize;
        let mut name = Vec::new();
        // Allocate the absent objects of this write before their data
        // writes, so a reader sees PENDING rather than NONEXISTENT while the
        // data is in flight. One class call covers each contiguous absent
        // object run; striped requests may touch a disjoint set of objects.
        let allocated = if let Some(owner) = &self.ownership.mapped {
            Self::pipelined_allocation_objects(&self.layout, raw, accepted, |object| {
                owner.map.state(object)
            })
        } else {
            Vec::new()
        };
        for run in allocated.chunk_by(|object, next| *next == object + 1) {
            if let Err(error) = self.prepare_owned_default_range(run[0]..run[run.len() - 1] + 1) {
                status = error;
                break;
            }
        }
        // One object write per object extent, its payload the pieces of the
        // fragments (an application iovec) that cover it: a guest's scatter
        // list must not multiply the RADOS writes (doc/perf/kvm-reference_host-20261111.md K1).
        let mut pieces: Vec<&[u8]> = Vec::new();
        let mut position = (0usize, 0usize);
        while status == 0 && cursor < accepted {
            let at = raw + cursor as u64;
            let Some(extent) = self
                .layout
                .first_extent(at, (accepted - cursor) as u64)
                .filter(|extent| extent.length != 0)
            else {
                status = -libc::EIO;
                break;
            };
            let Ok(object) = object_cstr(&self.layout, extent.object_number, &mut name) else {
                status = -libc::EIO;
                break;
            };
            if !take_pieces(
                fragments,
                &mut position,
                extent.length as usize,
                &mut pieces,
            ) {
                status = -libc::EIO;
                break;
            }
            let arg = fanout.begin();
            let submitted = unsafe {
                self.lane.submit_object_write(
                    &permit,
                    object,
                    self.observed.observed.head.snap_context(),
                    &pieces,
                    extent.object_offset,
                    crate::rados_context::PipelinedSubmit {
                        aio,
                        arg,
                        callback: object_write_done,
                    },
                )
            };
            if submitted != 0 {
                unsafe { WriteFanout::complete(arg, submitted) };
                status = submitted;
                break;
            }
            cursor += extent.length as usize;
        }
        // The watch permit drops before `done`: deferred notification ACKs
        // follow the data writes, as on the serial path. Allocated objects
        // become EXISTS after their data write, before the image write
        // settles.
        let mut permit = Some(permit);
        let mut done = Some(done);
        fanout.finish_submission(
            status,
            Box::new(move |status, acked| {
                let settle = move |permit: &mut Option<WritePermit>,
                                   done: &mut Option<crate::pipelined_write::WriteDone>,
                                   result: i32| {
                    if let Some(permit) = permit.take() {
                        drop(permit);
                    }
                    if let Some(done) = done.take() {
                        done(result, acked);
                    }
                };
                if allocated.is_empty() {
                    settle(&mut permit, &mut done, status);
                    return;
                }
                // Never issue the EXISTS class call from this thread: it is
                // the provider's callback-domain thread, and a synchronous
                // class call waits for a completion that needs that same
                // domain. A dedicated finish pool keeps the job from being
                // starved by serial writes that wait for their pipeline turn
                // on the main pool.
                let writer = Arc::clone(&writer);
                crate::serial_worker::submit_finish(Box::new(move || {
                    let mut writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
                    let result = Self::finish_allocated(&mut writer, &allocated, status);
                    settle(&mut permit, &mut done, result);
                }));
            }),
        );
        fanout
    }

    fn validate_retained_data(
        &mut self,
        permit: &WritePermit,
        generation: u64,
        epoch: u64,
    ) -> Result<(), c_int> {
        self.validate_retained_admin(permit, generation, None)?;
        if self.managed_owner().epoch() != epoch {
            return Err(-crate::ERESTART);
        }
        Ok(())
    }

    /// Absent physical objects touched by one pipelined write, sorted and
    /// unique: a striped write can revisit an object and skip the lanes
    /// between its touched objects, so only the touched objects count.
    #[cfg(feature = "experimental-aio")]
    fn pipelined_allocation_objects(
        layout: &ImageLayout,
        offset: u64,
        accepted: usize,
        state: impl Fn(u64) -> Option<ObjectState>,
    ) -> Vec<u64> {
        let end = offset
            .saturating_add(accepted as u64)
            .min(layout.image_size());
        let mut objects = Vec::new();
        let mut logical = offset;
        while logical < end {
            let Some(extent) = layout
                .first_extent(logical, end - logical)
                .filter(|extent| extent.length != 0)
            else {
                break;
            };
            if state(extent.object_number) == Some(ObjectState::Nonexistent) {
                objects.push(extent.object_number);
            }
            logical += extent.length;
        }
        objects.sort_unstable();
        objects.dedup();
        objects
    }

    /// Finalize the objects this pipelined write allocated; the first error
    /// wins over the data-write status.
    #[cfg(feature = "experimental-aio")]
    fn finish_allocated(writer: &mut FlatImageWriter, allocated: &[u64], status: i32) -> i32 {
        Self::finish_allocated_ranges(allocated, status, |range| {
            // An overlapping successful write can already have finalized
            // these objects. Keep that no-RPC shortcut; the class predicate
            // leaves other states within a mixed run unchanged.
            let pending = writer.ownership.mapped.as_ref().is_some_and(|owner| {
                range
                    .clone()
                    .any(|object| owner.map.state(object) == Some(ObjectState::Pending))
            });
            if pending {
                writer.finish_default_range(range)
            } else {
                Ok(())
            }
        })
    }

    #[cfg(feature = "experimental-aio")]
    fn finish_allocated_ranges(
        allocated: &[u64],
        status: i32,
        mut finish: impl FnMut(std::ops::Range<u64>) -> Result<(), c_int>,
    ) -> i32 {
        // A failed data write leaves its objects PENDING (a reader probes the
        // object; a map rebuild reconciles it): EXISTS would claim data that
        // may not be there.
        if status != 0 {
            return status;
        }
        let mut result = status;
        for run in allocated.chunk_by(|object, next| *next == object + 1) {
            if let Err(status) = finish(run[0]..run[run.len() - 1] + 1)
                && result == 0
            {
                result = status;
            }
        }
        result
    }

    /// Decide whether one write's map transitions can be batched: an
    /// unstriped layout, a contiguous object run, and every object still
    /// absent (adr 0532 am. 2).
    fn batchable_object_range(
        stripe_count: u64,
        first: u64,
        last: u64,
        state: impl Fn(u64) -> Option<ObjectState>,
    ) -> Option<std::ops::Range<u64>> {
        if stripe_count != 1 || first > last {
            return None;
        }
        (first..last + 1)
            .all(|object| state(object) == Some(ObjectState::Nonexistent))
            .then(|| first..last + 1)
    }

    fn write_raw_data_admitted(
        &mut self,
        offset: u64,
        fragments: &[&[u8]],
        accepted: usize,
        permit: &WritePermit,
        retained: (u64, u64),
        grant: &DataGrant,
    ) -> Result<usize, c_int> {
        let (generation, epoch) = retained;
        self.validate_retained_data(permit, generation, epoch)?;
        if accepted > isize::MAX as usize {
            return Err(-libc::EOVERFLOW);
        }
        if accepted == 0 {
            return Ok(0);
        }
        // One map transition pair for the whole write when it allocates a
        // contiguous object run and every object is still absent (adr 0532
        // am. 2). Mixed runs and striped layouts keep the per-object path.
        let first_object = self
            .layout
            .first_extent(offset, 1)
            .ok_or(-libc::EIO)?
            .object_number;
        let last_object = self
            .layout
            .first_extent(offset + accepted as u64 - 1, 1)
            .ok_or(-libc::EIO)?
            .object_number;
        let batch_range = Self::batchable_object_range(
            self.layout.stripe_count(),
            first_object,
            last_object,
            |object| {
                self.ownership
                    .mapped
                    .as_ref()
                    .and_then(|owner| owner.map.state(object))
            },
        );
        if let Some(range) = &batch_range {
            self.prepare_owned_default_range(range.clone())?;
        }
        // One data op per object extent: the application's fragments are cut
        // at the extent boundaries into one gather list (adr 0532 K1).
        let mut cursor = 0usize;
        let mut position = (0usize, 0usize);
        let mut pieces = Vec::new();
        let mut name = Vec::new();
        while cursor < accepted {
            let logical = offset + cursor as u64;
            let extent = self
                .layout
                .first_extent(logical, (accepted - cursor) as u64)
                .ok_or(-libc::EIO)?;
            let object = object_cstr(&self.layout, extent.object_number, &mut name)?;
            self.validate_retained_data(permit, generation, epoch)?;
            if batch_range.is_none() {
                self.prepare_owned_default_object(extent.object_number)?;
            }
            if !take_pieces(
                fragments,
                &mut position,
                extent.length as usize,
                &mut pieces,
            ) {
                return Err(-libc::EINVAL);
            }
            self.write_data_extent(
                permit,
                extent.object_number,
                object,
                &pieces,
                extent.object_offset,
                grant,
            )?;
            self.validate_retained_data(permit, generation, epoch)?;
            if batch_range.is_none() {
                self.finish_default_object(extent.object_number)?;
            }
            cursor += extent.length as usize;
        }
        if let Some(range) = batch_range {
            self.finish_default_range(range)?;
        }
        Ok(accepted)
    }

    /// Write one object extent from its gather list (`pieces`, cut from the
    /// application's fragments): one data op per call, including copy-up.
    fn write_data_extent(
        &mut self,
        permit: &WritePermit,
        number: u64,
        object: &std::ffi::CStr,
        data: &[&[u8]],
        offset: u64,
        _grant: &DataGrant,
    ) -> Result<(), c_int> {
        // A whole-object replacement without child snapshots needs no
        // inherited bytes: an ordinary write, no copy-up (RBDIO-3).
        let length = data.iter().map(|piece| piece.len() as u64).sum();
        let inherited =
            self.object_inherits(number) && !self.replaces_inherited_object(offset, length);
        let mut status = if inherited {
            self.lane.write_existing_object(
                permit,
                object,
                self.observed.observed.head.snap_context(),
                data,
                offset,
            )
        } else {
            self.lane.write_object(
                permit,
                object,
                self.observed.observed.head.snap_context(),
                data,
                offset,
            )
        };
        if status == -libc::ENOENT && inherited {
            let empty = self.copyup_clone_object(permit, number)?;
            status = if empty {
                self.lane.write_after_empty_copyup(
                    permit,
                    object,
                    self.observed.observed.head.snap_context(),
                    data,
                    offset,
                )
            } else {
                self.lane.write_existing_object(
                    permit,
                    object,
                    self.observed.observed.head.snap_context(),
                    data,
                    offset,
                )
            };
        }
        if status == 0 { Ok(()) } else { Err(status) }
    }

    fn write_pattern_extent(
        &mut self,
        permit: &WritePermit,
        number: u64,
        object: &std::ffi::CStr,
        pattern: &[u8],
        range: std::ops::Range<u64>,
        _grant: &DataGrant,
    ) -> Result<(), c_int> {
        // A whole-object replacement without child snapshots needs no
        // inherited bytes: an ordinary write, no copy-up (RBDIO-3).
        let inherited = self.object_inherits(number)
            && !self.replaces_inherited_object(range.start, range.end - range.start);
        let mut status = if inherited {
            self.lane.writesame_existing_object(
                permit,
                object,
                self.observed.observed.head.snap_context(),
                pattern,
                range.clone(),
            )
        } else {
            self.lane.writesame_object(
                permit,
                object,
                self.observed.observed.head.snap_context(),
                pattern,
                range.end - range.start,
                range.start,
            )
        };
        if status == -libc::ENOENT && inherited {
            let empty = self.copyup_clone_object(permit, number)?;
            status = if empty {
                self.lane.writesame_after_empty_copyup(
                    permit,
                    object,
                    self.observed.observed.head.snap_context(),
                    pattern,
                    range,
                )
            } else {
                self.lane.writesame_existing_object(
                    permit,
                    object,
                    self.observed.observed.head.snap_context(),
                    pattern,
                    range,
                )
            };
        }
        if status == 0 { Ok(()) } else { Err(status) }
    }

    /// Apply a clipped discard or zero request to the watched flat head.
    /// Partial discard reports the accepted bytes without changing stored
    /// data, matching the pinned flat-image reference behavior.
    pub fn sparse(&mut self, offset: u64, length: u64, thick: Option<bool>) -> Result<u64, c_int> {
        let granularity = match thick {
            None => self.discard_granularity,
            Some(_) => 0,
        };
        self.sparse_with_granularity(offset, length, thick, granularity)
    }

    /// [`Self::sparse`] with an explicit discard granularity. Journal replay
    /// passes the granularity recorded in the event (spec J3); ordinary
    /// callers use the effective image config.
    fn sparse_with_granularity(
        &mut self,
        offset: u64,
        length: u64,
        thick: Option<bool>,
        granularity: u64,
    ) -> Result<u64, c_int> {
        if length == 0 {
            return Ok(0);
        }
        // On an encrypted head every discard and zero writes encrypted
        // plaintext zeros like the reference crypto layer (raw zeros or a
        // removed/truncated object are not valid ciphertext for a partial
        // range); unaligned ranges go through the encrypted read-modify-write.
        self.refuse_encrypted_journal_data()?;
        if self.cryptor.is_some() {
            let size = self.logical_size()?;
            if offset >= size {
                return Ok(0);
            }
            return self.write_encrypted_generated(offset, length.min(size - offset), |_, _| {});
        }
        if self.refresh_required || self.watch.generation() != self.observed.generation() {
            self.refresh()?;
        }
        let size = self.layout.image_size();
        if offset >= size {
            return Err(-libc::EINVAL);
        }
        let accepted = length.min(size - offset);
        let plan = plan_sparse_mutations(&self.layout, offset, accepted, thick, granularity)?;
        self.ensure_data_owner()?;
        if plan.is_empty() {
            return Ok(accepted);
        }
        let permit = self
            .watch
            .admit_write(self.observed.generation())
            .map_err(watched_errno)?;
        let result = if self.capabilities.journaling {
            let discard_granularity = u32::try_from(granularity).map_err(|_| -libc::EOVERFLOW)?;
            let zero_pattern = [0u8; 512];
            let grant = self.admit_journal(|| match thick {
                // A thick zero is a fully provisioned zero pattern (spec J3).
                Some(true) => JournalEvent::WriteSame {
                    offset,
                    length: accepted,
                    pattern: &zero_pattern,
                },
                _ => JournalEvent::Discard {
                    offset,
                    length: accepted,
                    skip_partial: discard_granularity != 0,
                    discard_granularity,
                },
            })?;
            let result = self.sparse_execute(plan, &permit, &grant);
            self.complete_journal(grant, result.as_ref().map_or_else(|errno| *errno, |()| 0));
            result
        } else {
            self.sparse_execute(plan, &permit, &UNJOURNALED_GRANT)
        };
        result.map(|()| accepted)
    }

    /// Apply one sparse plan under the admitted write permit.
    fn sparse_execute(
        &mut self,
        plan: Vec<(u64, u64, u64, SparseMutation)>,
        permit: &WritePermit,
        _grant: &DataGrant,
    ) -> Result<(), c_int> {
        let mut name = Vec::new();
        for (object_number, mut object_offset, object_length, mut action) in plan {
            let inherited = self.object_inherits(object_number);
            if self.purpose == WritePurpose::NativeImport
                && !inherited
                && matches!(action, SparseMutation::Remove)
            {
                // A missing imported object means source fallback. Retain a
                // real empty local head object so a whole-object discard
                // remains authoritative after execute completes.
                action = SparseMutation::Truncate;
                object_offset = 0;
            }
            if inherited && matches!(action, SparseMutation::Remove) {
                action = SparseMutation::Truncate;
                object_offset = 0;
            }
            if self.object_map_available() {
                let state = self
                    .ownership
                    .mapped
                    .as_ref()
                    .and_then(|owner| owner.map.state(object_number))
                    .ok_or(-libc::EIO)?;
                if state == ObjectState::Nonexistent
                    && self
                        .ownership
                        .mapped
                        .as_ref()
                        .is_some_and(|owner| owner.leases.map_access.shortcuts_valid())
                    && !inherited
                    && !matches!(action, SparseMutation::ThickZero)
                {
                    // The pinned reference skips a discard on an object that
                    // does not exist when the image has no parent: the object
                    // is already in the requested state.
                    continue;
                }
                self.prepare_default_object(object_number)?;
            }
            self.layout.write_object_name(object_number, &mut name);
            let object = CString::new(name.as_slice()).map_err(|_| -libc::EIO)?;
            // The empty inherited baseline is materialized by the combined
            // copyup+mutation op; track it so the object map finalizes to
            // EXISTS exactly when the op created the object.
            let mut materialized = false;
            let mut status =
                if inherited && self.replaces_inherited_object(object_offset, object_length) {
                    // The created object masks the parent: EXISTS like copy-up.
                    materialized = true;
                    self.lane.mutate_created_object(
                        permit,
                        &object,
                        self.observed.observed.head.snap_context(),
                        action,
                        object_offset..object_offset + object_length,
                    )
                } else if inherited {
                    self.lane.mutate_existing_object(
                        permit,
                        &object,
                        self.observed.observed.head.snap_context(),
                        action,
                        object_offset..object_offset + object_length,
                    )
                } else {
                    self.lane.mutate_object(
                        permit,
                        &object,
                        self.observed.observed.head.snap_context(),
                        action,
                        object_offset,
                        object_length,
                    )
                };
            if status == -libc::ENOENT && inherited {
                let empty = self.copyup_clone_object(permit, object_number)?;
                status = if empty {
                    materialized = true;
                    self.lane.sparse_after_empty_copyup(
                        permit,
                        &object,
                        self.observed.observed.head.snap_context(),
                        action,
                        object_offset..object_offset + object_length,
                    )
                } else {
                    self.lane.mutate_existing_object(
                        permit,
                        &object,
                        self.observed.observed.head.snap_context(),
                        action,
                        object_offset..object_offset + object_length,
                    )
                };
            }
            if status != 0 {
                return Err(status);
            }
            if self.object_map_available() {
                match action {
                    SparseMutation::Remove => {
                        self.finish_default_remove(object_number)?;
                    }
                    SparseMutation::ThickZero => {
                        self.finish_default_object(object_number)?;
                    }
                    SparseMutation::Truncate | SparseMutation::Zero => {
                        if materialized {
                            self.finish_default_object(object_number)?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Repeat a caller-owned pattern across a clipped logical image range.
    /// Object splits preserve the logical phase without materializing the
    /// expanded image bytes.
    pub fn writesame(
        &mut self,
        offset: u64,
        length: usize,
        pattern: &[u8],
    ) -> Result<usize, c_int> {
        if pattern.is_empty() || !length.is_multiple_of(pattern.len()) {
            return Err(-libc::EINVAL);
        }
        // `rbd_discard_on_zeroed_write_same` (stock default true): an all-zero
        // pattern becomes a zero write, so a thin image stays thin instead of
        // allocating zero-filled objects. `Some(false)` zeroes exactly: the
        // granularity rounding of a discard would leave a sub-granularity
        // range in place. Only the public entry converts; a replayed
        // WriteSame journal event keeps its recorded pattern.
        if self.discard_on_zeroed_write_same && pattern.iter().all(|byte| *byte == 0) {
            return self
                .sparse(offset, length as u64, Some(false))
                .map(|accepted| accepted as usize);
        }
        self.writesame_body(offset, length, pattern)
    }

    /// Journal replay of a write-same event: the recorded extent may be
    /// clipped at the image end, so the API's multiple-of-pattern rule does
    /// not apply.
    fn writesame_range(
        &mut self,
        offset: u64,
        length: usize,
        pattern: &[u8],
    ) -> Result<usize, c_int> {
        if pattern.is_empty() {
            return Err(-libc::EINVAL);
        }
        self.writesame_body(offset, length, pattern)
    }

    fn writesame_body(
        &mut self,
        offset: u64,
        length: usize,
        pattern: &[u8],
    ) -> Result<usize, c_int> {
        if length == 0 {
            return Ok(0);
        }
        // An encrypted writesame expands the plaintext pattern and routes it
        // through the encrypted vector write, which encrypts per crypto block
        // with the correct XTS address. The raw RADOS writesame fast path cannot
        // express per-sector encryption.
        self.refuse_encrypted_journal_data()?;
        if self.cryptor.is_some() {
            let size = self.logical_size()?;
            if offset >= size {
                return Err(-libc::EINVAL);
            }
            let accepted = (length as u64).min(size - offset);
            return self
                .write_encrypted_generated(offset, accepted, |done, chunk| {
                    fill_pattern(chunk, pattern, (done % pattern.len() as u64) as usize)
                })
                .map(|written| written as usize);
        }
        if self.refresh_required || self.watch.generation() != self.observed.generation() {
            self.refresh()?;
        }
        if offset >= self.layout.image_size() {
            return Err(-libc::EINVAL);
        }
        self.ensure_data_owner()?;
        let permit = self
            .watch
            .admit_write(self.observed.generation())
            .map_err(watched_errno)?;
        let size = self.layout.image_size();
        if offset >= size {
            return Err(-libc::EINVAL);
        }
        let accepted = length.min((size - offset).min(usize::MAX as u64) as usize);
        if self.capabilities.journaling {
            let grant = self.admit_journal(|| JournalEvent::WriteSame {
                offset,
                length: accepted as u64,
                pattern,
            })?;
            let result = self.writesame_admitted(offset, accepted, pattern, &permit, &grant);
            self.complete_journal(grant, result.as_ref().map_or_else(|errno| *errno, |_| 0));
            result
        } else {
            self.writesame_admitted(offset, accepted, pattern, &permit, &UNJOURNALED_GRANT)
        }
    }

    /// Apply one admitted write-same request; object splits preserve the
    /// logical pattern phase without materializing the expanded bytes.
    fn writesame_admitted(
        &mut self,
        offset: u64,
        accepted: usize,
        pattern: &[u8],
        permit: &WritePermit,
        grant: &DataGrant,
    ) -> Result<usize, c_int> {
        let mut cursor = 0usize;
        let mut name = Vec::new();
        while cursor < accepted {
            let extent = self
                .layout
                .first_extent(offset + cursor as u64, (accepted - cursor) as u64)
                .ok_or(-libc::EIO)?;
            self.layout
                .write_object_name(extent.object_number, &mut name);
            let object = CString::new(name.as_slice()).map_err(|_| -libc::EIO)?;
            self.prepare_default_object(extent.object_number)?;
            let mut used = 0usize;
            let extent_length = extent.length as usize;
            while used < extent_length {
                let phase = (cursor + used) % pattern.len();
                let remaining = extent_length - used;
                let at = extent.object_offset + used as u64;
                let (step, status) = if phase == 0
                    && remaining >= pattern.len()
                    && pattern.len() <= u32::MAX as usize / 2
                {
                    let step = remaining - remaining % pattern.len();
                    let status = self
                        .write_pattern_extent(
                            permit,
                            extent.object_number,
                            &object,
                            pattern,
                            at..at + step as u64,
                            grant,
                        )
                        .err()
                        .unwrap_or(0);
                    (step, status)
                } else {
                    let step = remaining
                        .min(pattern.len() - phase)
                        .min(u32::MAX as usize / 2);
                    let piece = &pattern[phase..phase + step];
                    let status = self
                        .write_data_extent(
                            permit,
                            extent.object_number,
                            &object,
                            std::slice::from_ref(&piece),
                            at,
                            grant,
                        )
                        .err()
                        .unwrap_or(0);
                    (step, status)
                };
                if status != 0 {
                    return Err(status);
                }
                used += step;
            }
            self.finish_default_object(extent.object_number)?;
            cursor += extent_length;
        }
        Ok(accepted)
    }

    /// Write a generated plaintext range on an encrypted head one raw data
    /// extent at a time, so staging never exceeds one object extent however
    /// large the request. `fill(done, chunk)` produces the plaintext for the
    /// chunk starting `done` bytes into the range. Chunk ends are rounded up
    /// to whole crypto units, so aligned requests need no read-modify-write.
    /// The caller clips `length` to the logical image size first.
    fn write_encrypted_generated(
        &mut self,
        offset: u64,
        length: u64,
        mut fill: impl FnMut(u64, &mut [u8]),
    ) -> Result<u64, c_int> {
        let cryptor = self.cryptor.clone().ok_or(-libc::EINVAL)?;
        let sector = cryptor.sector_size() as u64;
        let data_offset = cryptor.data_offset();
        let mut done = 0u64;
        while done < length {
            let at = offset + done;
            let raw = at.checked_add(data_offset).ok_or(-libc::EOVERFLOW)?;
            let extent = self
                .layout
                .first_extent(raw, length - done)
                .ok_or(-libc::EIO)?;
            let chunk = encrypted_chunk_len(at, extent.length, offset + length, sector)?;
            // The buffer is zero-initialised and only rewritten by `fill`, so a
            // zero generator leaves it untouched.
            let written = self
                .write_encrypted_staged(&cryptor, at, chunk, |plaintext| fill(done, plaintext))?;
            done += written as u64;
            if written != chunk {
                break;
            }
        }
        Ok(done)
    }

    /// Encrypted compare-and-write: read the enclosing crypto block, decrypt,
    /// compare against the expected plaintext, and on a match encrypt the
    /// replacement and write the block back. This follows the pinned
    /// reference, which performs encrypted compare-and-write as a
    /// read-modify-write over the aligned block (the stored bytes are
    /// ciphertext, so a raw atomic compare cannot express a plaintext match).
    /// The mismatch offset is the first differing index within the compare
    /// buffer (no data-object base), and the write-back is guarded by the
    /// object version the comparison read observed.
    fn compare_and_write_encrypted_parts(
        &mut self,
        cryptor: &rustyrbd::luks::Cryptor,
        offset: u64,
        expected: &[u8],
        replacement: &[&[u8]],
    ) -> Result<usize, (c_int, Option<u64>)> {
        if self.refresh_required || self.watch.generation() != self.observed.generation() {
            self.refresh().map_err(|status| (status, None))?;
        }
        let size = self.logical_size().map_err(|status| (status, None))?;
        if offset >= size {
            return Err((-libc::EINVAL, None));
        }
        let accepted = expected.len().min((size - offset) as usize);
        if accepted == 0 {
            return Ok(0);
        }
        let block = cryptor.sector_size() as u64;
        encrypted_stripe_refused(&self.layout, block).map_err(|status| (status, None))?;
        let data_offset = cryptor.data_offset();
        // Admission (spec encrypted-compare-write-source "Admission"): the
        // request maps to exactly one object extent inside one stripe unit.
        // `rustyrbd::layout` proves that admission then always leaves the
        // enclosing crypto-unit fragment in this object and covering the
        // request, so a "unit crosses objects" refusal cannot be reached.
        let req_extent = self
            .layout
            .first_extent(offset + data_offset, accepted as u64)
            .ok_or((-libc::EIO, None))?;
        if req_extent.length != accepted as u64 {
            return Err((-libc::EINVAL, None));
        }
        // The atomic request stays within one object. Only that object's
        // intersections with the enclosing crypto units need to be read and
        // guarded; XTS blocks can be transformed at their logical offsets.
        let end = (offset + accepted as u64)
            .checked_next_multiple_of(block)
            .ok_or((-libc::EOVERFLOW, None))?;
        let raw_end = end
            .checked_add(data_offset)
            .ok_or((-libc::EOVERFLOW, None))?;
        let extended = (raw_end > self.layout.image_size())
            .then(|| self.layout.as_ref().clone().with_image_size(raw_end));
        let fragment = extended
            .as_ref()
            .unwrap_or(&self.layout)
            .crypto_object_range(
                offset + data_offset,
                data_offset,
                block,
                accepted as u64,
                u64::MAX,
            )
            .ok_or((-libc::EIO, None))?;
        let start = fragment.logical_offset;
        let unit_extent = fragment.extent;
        let unit_len = usize::try_from(unit_extent.length).map_err(|_| (-libc::EOVERFLOW, None))?;
        self.ensure_data_owner().map_err(|status| (status, None))?;
        let permit = self
            .watch
            .admit_write(self.observed.generation())
            .map_err(|error| (watched_errno(error), None))?;
        let mut name = Vec::new();
        self.layout
            .write_object_name(unit_extent.object_number, &mut name);
        let object = CString::new(name.as_slice()).map_err(|_| (-libc::EIO, None))?;
        self.materialize_clone_object(&permit, unit_extent.object_number)
            .map_err(|status| (status, None))?;
        let original_state = self
            .ownership
            .mapped
            .as_ref()
            .map(|owner| {
                owner
                    .map
                    .state(unit_extent.object_number)
                    .ok_or((-libc::EIO, None))
            })
            .transpose()?;
        self.prepare_default_object(unit_extent.object_number)
            .map_err(|status| (status, None))?;
        let skip = (offset - start) as usize;
        let mut buffer = vec![0u8; unit_len];
        // Version-guarded read-modify-write: the write commits only over the
        // exact object state the comparison saw. A guard failure means a
        // concurrent committed mutation; the protocol restarts from the read
        // (spec ffi-encryption "Encrypted compare-and-write").
        let mut copyup_tried = false;
        loop {
            #[cfg(not(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64")))]
            let observed = self
                .lane
                .read_object_versioned(&object, &mut buffer, unit_extent.object_offset)
                .map_err(|status| (status, None))?;
            #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
            let observed = self
                .lane
                .read_sparse_object_versioned(
                    &self.contexts,
                    &object,
                    buffer.len(),
                    unit_extent.object_offset,
                )
                .map_err(|status| (status, None))?;
            if copyup_wanted(
                observed.is_none(),
                self.object_inherits(unit_extent.object_number),
                copyup_tried,
            ) {
                // A clone object removed after materialization: copy up again.
                // A parent range without data materializes nothing; the next
                // absent read then takes the exclusive-create path (zeroes).
                self.materialize_clone_object(&permit, unit_extent.object_number)
                    .map_err(|status| (status, None))?;
                copyup_tried = true;
                continue;
            }
            #[cfg(not(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64")))]
            let version = {
                encrypted_unit_plaintext(
                    cryptor,
                    &mut buffer,
                    observed.map(|(bytes, _)| bytes),
                    start,
                )
                .map_err(|status| (status, None))?;
                observed.map(|(_, version)| version)
            };
            #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
            let version = match observed {
                Some((reply, version)) => {
                    crate::rados_context::sparse_read::decrypt_reply(
                        reply,
                        unit_extent.object_offset,
                        start,
                        &mut buffer,
                        cryptor,
                    )
                    .map_err(|status| (status, None))?;
                    Some(version)
                }
                None => {
                    buffer.fill(0);
                    None
                }
            };
            #[cfg(feature = "lab-diagnostics")]
            run_lab_crypto_rmw_hook();
            let window = &mut buffer[skip..skip + accepted];
            if let Some(index) = first_mismatch(window, &expected[..accepted]) {
                if let Some(original) = original_state {
                    self.restore_default_object(unit_extent.object_number, original)
                        .map_err(|status| (status, None))?;
                }
                return Err((-libc::EILSEQ, Some(index as u64)));
            }
            let mut cursor = 0;
            for fragment in replacement {
                let count = fragment.len().min(accepted - cursor);
                window[cursor..cursor + count].copy_from_slice(&fragment[..count]);
                cursor += count;
                if cursor == accepted {
                    break;
                }
            }
            cryptor
                .crypt_blocks(&mut buffer, start, false)
                .map_err(|_| (-libc::EIO, None))?;
            let written = self
                .lane
                .write_object_if_unchanged(
                    &permit,
                    &object,
                    self.observed.observed.head.snap_context(),
                    &buffer,
                    unit_extent.object_offset,
                    version,
                )
                .map_err(|status| (status, None))?;
            if written {
                break;
            }
            // Concurrent committed mutation: the object may have been
            // removed again, so a fresh copy-up is allowed.
            copyup_tried = false;
        }
        self.finish_default_object(unit_extent.object_number)
            .map_err(|status| (status, None))?;
        Ok(accepted)
    }

    /// Atomically compare and replace bytes within one data object. On a
    /// mismatch the location is the image-absolute offset of the first
    /// differing byte (doc/spec/rustyrbd/cxx-abi.md Note S7 CAW).
    pub fn compare_and_write(
        &mut self,
        offset: u64,
        expected: &[u8],
        replacement: &[u8],
    ) -> Result<usize, (c_int, Option<u64>)> {
        self.compare_and_write_parts(offset, expected, &[replacement])
    }

    /// Compare concatenated fragments and write separately fragmented
    /// replacement bytes in one object-local RADOS transaction.
    pub fn compare_and_write_vectored(
        &mut self,
        offset: u64,
        expected: &[&[u8]],
        replacement: &[&[u8]],
    ) -> Result<usize, (c_int, Option<u64>)> {
        let mut total = 0usize;
        for fragment in expected {
            total = total
                .checked_add(fragment.len())
                .ok_or((-libc::EOVERFLOW, None))?;
        }
        if expected.len() == 1 {
            return self.compare_and_write_parts(offset, expected[0], replacement);
        }
        let mut contiguous = Vec::new();
        contiguous
            .try_reserve_exact(total)
            .map_err(|_| (-libc::ENOMEM, None))?;
        for fragment in expected {
            contiguous.extend_from_slice(fragment);
        }
        self.compare_and_write_parts(offset, &contiguous, replacement)
    }

    fn compare_and_write_parts(
        &mut self,
        offset: u64,
        expected: &[u8],
        replacement: &[&[u8]],
    ) -> Result<usize, (c_int, Option<u64>)> {
        let mut replacement_length = 0usize;
        for fragment in replacement {
            replacement_length = replacement_length
                .checked_add(fragment.len())
                .ok_or((-libc::EOVERFLOW, None))?;
        }
        if expected.len() != replacement_length {
            return Err((-libc::EINVAL, None));
        }
        if expected.is_empty() {
            return Ok(0);
        }
        if self.refuse_encrypted_journal_data() != Ok(()) {
            return Err((-libc::EOPNOTSUPP, None));
        }
        if let Some(cryptor) = self.cryptor.clone() {
            return self.compare_and_write_encrypted_parts(&cryptor, offset, expected, replacement);
        }
        if self.refresh_required || self.watch.generation() != self.observed.generation() {
            self.refresh().map_err(|status| (status, None))?;
        }
        if offset >= self.layout.image_size() {
            return Err((-libc::EINVAL, None));
        }
        let initial_accepted = expected
            .len()
            .min((self.layout.image_size() - offset).min(usize::MAX as u64) as usize);
        let initial_extent = self
            .layout
            .first_extent(offset, initial_accepted as u64)
            .ok_or((-libc::EIO, None))?;
        if initial_extent.length != initial_accepted as u64 {
            return Err((-libc::EINVAL, None));
        }
        self.ensure_data_owner().map_err(|status| (status, None))?;
        let permit = self
            .watch
            .admit_write(self.observed.generation())
            .map_err(|error| (watched_errno(error), None))?;
        let size = self.layout.image_size();
        if offset >= size {
            return Err((-libc::EINVAL, None));
        }
        let accepted = expected
            .len()
            .min((size - offset).min(usize::MAX as u64) as usize);
        let extent = self
            .layout
            .first_extent(offset, accepted as u64)
            .ok_or((-libc::EIO, None))?;
        if extent.length != accepted as u64 {
            return Err((-libc::EINVAL, None));
        }
        if self.capabilities.journaling {
            // The journal event needs contiguous compare and replacement
            // buffers; the writer records it as one whole request.
            let mut replacement_data = Vec::new();
            replacement_data
                .try_reserve_exact(accepted)
                .map_err(|_| (-libc::ENOMEM, None))?;
            let mut cursor = 0usize;
            for fragment in replacement {
                let count = fragment.len().min(accepted - cursor);
                replacement_data.extend_from_slice(&fragment[..count]);
                cursor += count;
                if cursor == accepted {
                    break;
                }
            }
            let grant = self
                .admit_journal(|| JournalEvent::CompareAndWrite {
                    offset,
                    length: accepted as u64,
                    compare: &expected[..accepted],
                    replacement: &replacement_data,
                })
                .map_err(|status| (status, None))?;
            let result = self.compare_and_write_admitted(
                offset,
                accepted,
                expected,
                replacement,
                &permit,
                &grant,
            );
            self.complete_journal(
                grant,
                result.as_ref().map_or_else(|(status, _)| *status, |_| 0),
            );
            result
        } else {
            self.compare_and_write_admitted(
                offset,
                accepted,
                expected,
                replacement,
                &permit,
                &UNJOURNALED_GRANT,
            )
        }
    }

    /// Dispatch one admitted compare-and-write. A mismatch keeps its
    /// `-EILSEQ` result, which the journal records as a completed event.
    fn compare_and_write_admitted(
        &mut self,
        offset: u64,
        accepted: usize,
        expected: &[u8],
        replacement: &[&[u8]],
        permit: &WritePermit,
        _grant: &DataGrant,
    ) -> Result<usize, (c_int, Option<u64>)> {
        let extent = self
            .layout
            .first_extent(offset, accepted as u64)
            .ok_or((-libc::EIO, None))?;
        let mut name = Vec::new();
        self.layout
            .write_object_name(extent.object_number, &mut name);
        let object = CString::new(name.as_slice()).map_err(|_| (-libc::EIO, None))?;
        self.materialize_clone_object(permit, extent.object_number)
            .map_err(|status| (status, None))?;
        let original_state = self
            .ownership
            .mapped
            .as_ref()
            .map(|owner| {
                owner
                    .map
                    .state(extent.object_number)
                    .ok_or((-libc::EIO, None))
            })
            .transpose()?;
        self.prepare_default_object(extent.object_number)
            .map_err(|status| (status, None))?;
        match self.lane.compare_and_write_object(
            permit,
            &object,
            self.observed.observed.head.snap_context(),
            &expected[..accepted],
            replacement,
            extent.object_offset,
        ) {
            CompareWriteOutcome::Written => {
                self.finish_default_object(extent.object_number)
                    .map_err(|status| (status, None))?;
                Ok(accepted)
            }
            CompareWriteOutcome::Mismatch(index) => {
                if let Some(original) = original_state {
                    self.restore_default_object(extent.object_number, original)
                        .map_err(|status| (status, None))?;
                }
                if index >= accepted as u64 {
                    return Err((-libc::EIO, None));
                }
                // The `cmpext` index counts from the compare range's start
                // (`extent.object_offset` within the object), so the first
                // differing byte is image-absolute `offset + index`
                // (doc/spec/rustyrbd/cxx-abi.md Note S7 CAW).
                let location = offset.checked_add(index).ok_or((-libc::EIO, None))?;
                Err((-libc::EILSEQ, Some(location)))
            }
            CompareWriteOutcome::Failed(status) => Err((status, None)),
        }
    }

    /// Close the watch after all writes on this serial owner return.
    pub fn close(mut self) -> c_int {
        self.watch.close_admin_requests();
        let owner_status = self.release_owner();
        let watch_status = self.watch.close();
        if owner_status != 0 {
            owner_status
        } else {
            watch_status
        }
    }

    /// Re-execute one journaled operation during recovery (spec "Op events"
    /// apply table). The journal session is `Opening`, so the owner functions
    /// this calls run their mutations unjournaled.
    fn apply_operation(&mut self, event: &JournalEvent<'_>) -> Result<(), i32> {
        match event {
            JournalEvent::Snapshot {
                kind,
                name,
                namespace,
                ..
            } => match kind {
                JournalEventKind::Create => self
                    .commit_create_snapshot_on_owner(name, namespace, None, false)
                    .map(|_| ()),
                JournalEventKind::Remove => self.apply_snapshot_remove(name, namespace),
                JournalEventKind::Protect | JournalEventKind::Unprotect => self
                    .apply_snapshot_protect(
                        name,
                        namespace,
                        matches!(kind, JournalEventKind::Protect),
                    ),
                JournalEventKind::Rollback => self.apply_snapshot_rollback(name, namespace),
            },
            JournalEvent::SnapshotRename {
                destination_name,
                snapshot_id,
                ..
            } => self
                .rename_snapshot_by_id(*snapshot_id, destination_name)
                .map(|_| ()),
            JournalEvent::ImageRename { new_name, .. } => self.apply_image_rename(new_name),
            JournalEvent::Resize { size, .. } => {
                self.commit_resize(*size, true, |_, _| 0).map(|_| ())
            }
            JournalEvent::Flatten { .. } => self.apply_flatten(),
            JournalEvent::MirrorPromoteDemote => Ok(()),
            JournalEvent::SnapshotLimit { limit, .. } => {
                let status = self.set_snapshot_limit(*limit);
                if status == 0 { Ok(()) } else { Err(status) }
            }
            JournalEvent::FeatureUpdate {
                features, enabled, ..
            } => self.apply_feature_update(*features, *enabled),
            JournalEvent::MetadataSet { key, value, .. } => {
                let input = metadata_input(key, Some(value));
                self.commit_metadata_mutation(c"metadata_set", &input, key.starts_with(b"conf_"))
                    .map(|_| ())
            }
            JournalEvent::MetadataRemove { key, .. } => {
                let input = metadata_input(key, None);
                self.commit_metadata_mutation(c"metadata_remove", &input, key.starts_with(b"conf_"))
                    .map(|_| ())
            }
            JournalEvent::Discard { .. }
            | JournalEvent::Write { .. }
            | JournalEvent::Flush
            | JournalEvent::WriteSame { .. }
            | JournalEvent::CompareAndWrite { .. }
            | JournalEvent::OpFinish { .. } => Err(-libc::EINVAL),
        }
    }

    /// Re-execute a journaled snapshot remove: prepare (idempotent trash
    /// marker), upstream detach, then the child retirement.
    fn apply_snapshot_remove(
        &mut self,
        name: &[u8],
        namespace: &SnapshotNamespace,
    ) -> Result<(), i32> {
        use crate::snapshot_remove::Target;
        match self.remove_snapshot_inner(Target::NamespaceName(name, namespace), &mut Vec::new()) {
            Ok(_) => Ok(()),
            // A remove recorded as successful may already have applied its
            // logical delete (trash marker with live clones); replay sees the
            // snapshot already trashed and prepare reports EBUSY.
            Err(status) if status == -libc::EBUSY => Ok(()),
            Err(status) => Err(status),
        }
    }

    /// Re-execute a journaled snapshot protect/unprotect by name and namespace.
    fn apply_snapshot_protect(
        &mut self,
        name: &[u8],
        namespace: &SnapshotNamespace,
        protect: bool,
    ) -> Result<(), i32> {
        let image_id = self.observed.observed.image_id.clone();
        let entry = self
            .find_snapshot(&image_id, |entry| {
                snapshot_name_namespace_eq(&entry.namespace, namespace) && entry.name == name
            })?
            .ok_or(-libc::ENOENT)?;
        self.commit_protect_snapshot_by_id(entry.id, protect)
            .map(|_| ())
    }

    /// Re-execute a journaled snapshot rollback by name and namespace.
    fn apply_snapshot_rollback(
        &mut self,
        name: &[u8],
        namespace: &SnapshotNamespace,
    ) -> Result<(), i32> {
        let image_id = self.observed.observed.image_id.clone();
        let snapshot = self
            .find_snapshot(&image_id, |entry| {
                snapshot_name_namespace_eq(&entry.namespace, namespace) && entry.name == name
            })?
            .ok_or(-libc::ENOENT)?;
        self.commit_rollback_to(&snapshot, |_, _| 0).map(|_| ())
    }

    /// Rename one snapshot by its stable ID (replay uses the recorded ID, so
    /// an already-applied rename is `-EEXIST`).
    fn rename_snapshot_by_id(
        &mut self,
        id: u64,
        destination: &[u8],
    ) -> Result<CommittedUpdate, c_int> {
        self.refresh()?;
        if self.operations_disabled() {
            return Err(-libc::EROFS);
        }
        self.ensure_owner()?;
        let permit = self
            .watch
            .admit_write(self.observed.generation())
            .map_err(watched_errno)?;
        self.finish_rename_snapshot(id, destination, permit, None)
    }

    /// Re-execute a journaled image rename through the ordinary directory
    /// transaction.
    fn apply_image_rename(&mut self, destination: &[u8]) -> Result<(), i32> {
        let status = self.commit_local_image_rename(destination);
        if status == 0 { Ok(()) } else { Err(status) }
    }

    /// Re-execute a journaled flatten's parent detach (the durable commit;
    /// the object copy-up is idempotent and precedes the journal start).
    fn apply_flatten(&mut self) -> Result<(), i32> {
        let mut status = self.mutate_header(c"parent_detach", &[]);
        if status == -libc::EOPNOTSUPP {
            status = self.mutate_header(c"remove_parent", &[]);
        }
        if status == 0 || status == -libc::ENOENT {
            Ok(())
        } else {
            Err(status)
        }
    }

    /// Re-execute a journaled feature update: set the recorded effective mask.
    fn apply_feature_update(&mut self, features: u64, enabled: bool) -> Result<(), i32> {
        self.refresh()?;
        if self.operations_disabled() {
            return Err(-libc::EROFS);
        }
        self.ensure_owner()?;
        let current_features = self.observed.observed.head.header().features;
        let desired = if enabled {
            current_features | features
        } else {
            current_features & !features
        };
        // An already-applied transition is a successful no-op; the enable and
        // disable executors refuse an empty request.
        if desired == current_features {
            return Ok(());
        }
        let generation = self.observed.generation();
        let permit = self.watch.admit_write(generation).map_err(watched_errno)?;
        self.validate_retained_admin(&permit, generation, None)?;
        let snapshots: Vec<u64> = self.observed.observed.head.snap_context().ids.clone();
        let status = if enabled {
            feature_update_enable(self, current_features, features, &snapshots)
        } else {
            feature_update_disable(self, current_features, features, &snapshots)
        };
        drop(permit);
        if status != 0 {
            return Err(status);
        }
        self.refresh_observed()?;
        Ok(())
    }
}

/// Journal recovery replays into the ordinary image DATA path (spec
/// "Owner-open replay lifecycle"). Recovery runs while the session is
/// `Opening`, so these calls never append journal events themselves; the
/// pipeline stays off and every replayed write is durable on return.
impl ReplayTarget for FlatImageWriter {
    fn image_size(&self) -> u64 {
        // Replay clips DATA events against the DATA-area size: the raw size
        // minus the loaded data offset (spec ffi-journal-io behaviour 4).
        let raw = self.layout.image_size();
        match self.cryptor.as_deref() {
            Some(crypto) => raw.saturating_sub(crypto.data_offset()),
            None => raw,
        }
    }

    fn write(&mut self, offset: u64, data: &[u8]) -> Result<(), i32> {
        self.write_vectored(offset, &[data]).map(|_| ())
    }

    fn discard(
        &mut self,
        offset: u64,
        length: u64,
        _skip_partial: bool,
        granularity: u32,
    ) -> Result<(), i32> {
        self.sparse_with_granularity(offset, length, None, u64::from(granularity))
            .map(|_| ())
    }

    fn write_same(&mut self, offset: u64, length: u64, pattern: &[u8]) -> Result<(), i32> {
        let length = usize::try_from(length).map_err(|_| -libc::EOVERFLOW)?;
        self.writesame_range(offset, length, pattern).map(|_| ())
    }

    fn compare_and_write(
        &mut self,
        offset: u64,
        _length: u64,
        compare: &[u8],
        data: &[u8],
    ) -> Result<(), i32> {
        self.compare_and_write(offset, compare, data)
            .map(|_| ())
            .map_err(|(status, _)| status)
    }

    fn flush(&mut self) -> Result<(), i32> {
        // The serial RADOS write path acknowledges only after the OSD
        // commit; replay never uses the pipelined early-ack path.
        Ok(())
    }

    fn apply_op(&mut self, event: &JournalEvent<'_>) -> Result<(), i32> {
        self.apply_operation(event)
    }
}

/// Whether a pipelined write may allocate absent objects: a valid map
/// shortcut, a flat head and a map the class accepts. Snapshots do not
/// matter: the head of an object that was absent at snapshot time is created
/// without a clone, and the write carries the head SnapContext, so the OSD
/// clones earlier versions itself.
fn allocation_candidate(shortcuts_valid: bool, flat_head: bool, object_count: u64) -> bool {
    shortcuts_valid && flat_head && object_count <= rustyrbd::MAX_OBJECT_MAP_OBJECTS
}

/// The object-map work one pipelined write needs for one touched object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PipelinedMapAction {
    /// The object is already allocated: no map transition.
    None,
    /// Fast-diff `EXISTS_CLEAN`: clear the clean marker before the data op.
    Clean,
    /// Absent: `NONEXISTENT -> PENDING` before and `PENDING -> EXISTS` after
    /// the data op (adr 0532 am. 2).
    Allocate,
}

/// Classify one object of a pipelined write. `None` keeps the write (a
/// pending object has a discard or remove in flight) on the serial path.
fn pipelined_map_action(
    state: ObjectState,
    allocation_allowed: bool,
) -> Option<PipelinedMapAction> {
    match state {
        ObjectState::Exists => Some(PipelinedMapAction::None),
        ObjectState::ExistsClean => Some(PipelinedMapAction::Clean),
        ObjectState::Nonexistent if allocation_allowed => Some(PipelinedMapAction::Allocate),
        ObjectState::Nonexistent | ObjectState::Pending => None,
    }
}

/// The next `length` bytes of `fragments` from `position` (fragment index,
/// bytes used of it) as pieces in `pieces` (cleared first), the position moved
/// past them; false when the fragments end first.
fn take_pieces<'a>(
    fragments: &[&'a [u8]],
    position: &mut (usize, usize),
    mut length: usize,
    pieces: &mut Vec<&'a [u8]>,
) -> bool {
    pieces.clear();
    let (fragment, used) = position;
    while length != 0 {
        let Some(source) = fragments.get(*fragment) else {
            return false;
        };
        let take = (source.len() - *used).min(length);
        if take != 0 {
            pieces.push(&source[*used..*used + take]);
        }
        *used += take;
        length -= take;
        if *used == source.len() {
            (*fragment, *used) = (*fragment + 1, 0);
        }
    }
    true
}

#[cfg(test)]
mod clone_tests;

#[cfg(test)]
mod tests {
    use super::{JournalAcquirePolicy, OpenRefusal, WritePurpose, writer_state};

    /// A scatter list cut at object extents: every extent gets the pieces that
    /// cover it (one RADOS write each), empty fragments vanish, a list that
    /// ends early refuses.
    #[test]
    fn take_pieces_cuts_fragments_at_extent_boundaries() {
        let data: Vec<u8> = (0..=255).collect();
        let fragments: Vec<&[u8]> =
            vec![&data[0..10], &data[10..10], &data[10..100], &data[100..256]];
        let mut position = (0, 0);
        let mut pieces = Vec::new();
        let mut joined = Vec::new();
        for (length, count) in [(64, 2), (64, 2), (128, 1)] {
            assert!(super::take_pieces(
                &fragments,
                &mut position,
                length,
                &mut pieces
            ));
            assert_eq!(pieces.len(), count, "extent of {length}");
            assert_eq!(
                pieces.iter().map(|piece| piece.len()).sum::<usize>(),
                length
            );
            joined.extend(pieces.concat());
        }
        assert_eq!(joined, data);
        assert_eq!(position, (4, 0));
        let mut position = (0, 0);
        assert!(!super::take_pieces(
            &fragments,
            &mut position,
            257,
            &mut pieces
        ));
    }

    /// RBDIO-9: a sector-aligned encrypted write gets a pipelined permit and
    /// its staged object payload is the XTS ciphertext of the plaintext; an
    /// unaligned range and one past the payload stay serial. The submitted
    /// write then lands at the raw data offset, not over the LUKS header.
    #[cfg(feature = "experimental-aio")]
    #[test]
    fn aligned_encrypted_write_pipelines_and_stages_ciphertext() {
        const DATA_OFFSET: u64 = 4096;
        let key = [0x11u8; 64];
        let handle = crate::image_api::test_image::writer(DATA_OFFSET + 8192, 0);
        let plaintext: Vec<u8> = (0..1024).map(|index| (index * 7) as u8).collect();
        {
            let mut writer = handle.lock().unwrap();
            writer.set_cryptor(
                rustyrbd::luks::Cryptor::new(&key, DATA_OFFSET, 512).expect("cryptor"),
            );

            assert!(writer.pipelined_write_permit(0, 512).is_some());
            assert!(writer.pipelined_write_permit(512, 1024).is_some());
            assert!(
                writer.pipelined_write_permit(1, 512).is_none(),
                "unaligned offset"
            );
            assert!(
                writer.pipelined_write_permit(0, 511).is_none(),
                "partial unit"
            );
            assert!(
                writer.pipelined_write_permit(8192, 512).is_none(),
                "past the logical payload"
            );

            let staged = writer
                .stage_pipelined_ciphertext(512, &[&plaintext[..512], &plaintext[512..]])
                .expect("stage");
            let xts = rustyrbd::luks::AesXts::new(&key, 512).expect("xts");
            let mut expected = plaintext.clone();
            xts.apply(&mut expected, 1, false).expect("encrypt");
            assert_eq!(staged, expected, "staged bytes are the XTS ciphertext");
            assert_ne!(staged, plaintext);
        }
        // RBD-1: the submit walks the raw layout, so the ciphertext of the
        // logical payload at 0 reaches the data offset.
        assert_encrypted_pipelined_write(&handle, &plaintext, 0xab);
    }

    /// RBDIO-9: the pipelined write of an encrypted head lands at the raw data
    /// offset of a standard LUKS1 and LUKS2 header, never at the logical
    /// offset (which would overwrite the header and keyslots).
    #[cfg(feature = "experimental-aio")]
    #[test]
    fn encrypted_pipelined_write_lands_at_the_luks_data_offsets() {
        use crate::rados_context::non_primary_fake;
        let key = [0x11u8; 64];
        let plaintext: Vec<u8> = (0..512).map(|index| (index * 7) as u8).collect();
        for (format, expected) in [
            (rustyrbd::luks::FORMAT_LUKS1, 2 << 20),
            (rustyrbd::luks::FORMAT_LUKS2, 16 << 20),
        ] {
            let data_offset =
                rustyrbd::luks::data_offset(format, key.len(), 1 << 20).expect("data offset");
            assert_eq!(data_offset, expected);
            non_primary_fake::clear_objects();
            let handle = crate::image_api::test_image::writer(data_offset + 512, 0);
            handle.lock().unwrap().set_cryptor(
                rustyrbd::luks::Cryptor::new(&key, data_offset, 512).expect("cryptor"),
            );
            assert_encrypted_pipelined_write(&handle, &plaintext, 0xab);
        }
        non_primary_fake::clear_objects();
    }

    /// Submit one aligned encrypted pipelined write of `plaintext` at logical
    /// 0 and check that its ciphertext lands at the raw data offset of the
    /// installed cryptor (object and object offset), that the served header
    /// region below the data offset keeps `header_byte`, and that the serial
    /// read path returns the plaintext.
    #[cfg(feature = "experimental-aio")]
    fn assert_encrypted_pipelined_write(
        handle: &std::sync::Arc<std::sync::Mutex<super::FlatImageWriter>>,
        plaintext: &[u8],
        header_byte: u8,
    ) {
        use crate::rados_context::non_primary_fake;
        let mut writer = handle.lock().unwrap_or_else(|poison| poison.into_inner());
        let data_offset = writer.cryptor().expect("cryptor").data_offset();
        let object_size = writer.layout.object_size();
        // Serve the header region the write must never touch, object by one.
        let mut headers = Vec::new();
        let mut name = Vec::new();
        let mut at = 0u64;
        while at < data_offset {
            let object = at / object_size;
            let length =
                (object * object_size + object_size).min(data_offset) - object * object_size;
            writer.layout.write_object_name(object, &mut name);
            non_primary_fake::set_object(&name, vec![header_byte; length as usize]);
            headers.push((name.clone(), length as usize));
            at = object * object_size + length;
        }
        let (permit, raw) = writer
            .pipelined_write_permit(0, plaintext.len() as u64)
            .expect("permit");
        assert_eq!(raw, data_offset, "the permit reports the raw start");
        let ciphertext = writer
            .stage_pipelined_ciphertext(0, &[plaintext])
            .expect("stage");
        let (tx, rx) = std::sync::mpsc::channel();
        let fanout = unsafe {
            writer.submit_pipelined_write(
                permit,
                raw,
                &[&ciphertext],
                std::sync::Arc::clone(handle),
                false,
                Box::new(move |status, _| tx.send(status).unwrap()),
            )
        };
        assert!(!fanout.try_early_ack());
        assert_eq!(rx.try_recv(), Ok(0));
        // One object write, at the raw extent of the data offset.
        let writes = non_primary_fake::aio_writes();
        assert_eq!(writes.len(), 1, "one object extent");
        writer
            .layout
            .write_object_name(raw / object_size, &mut name);
        assert_eq!(writes[0].0, name, "the raw data object");
        assert_eq!(writes[0].1, raw % object_size, "the raw object offset");
        assert_eq!(writes[0].2, ciphertext);
        // Every header object below the data offset is still header bytes.
        for (name, length) in &headers {
            let served = non_primary_fake::object(name).expect("served header object");
            assert!(
                served[..*length].iter().all(|byte| *byte == header_byte),
                "header of {} unchanged",
                String::from_utf8_lossy(name)
            );
        }
        // The serial read path returns the written plaintext.
        let mut read_back = vec![0u8; plaintext.len()];
        assert_eq!(writer.read(0, &mut read_back), Ok(plaintext.len()));
        assert_eq!(read_back, plaintext);
    }

    /// RBDIO-4: a fast-diff clean object writes on the pipelined path with one
    /// conditional clean-marker clear; an absent object is allocated without a
    /// snapshot precondition; a pending object stays serial.
    #[test]
    fn pipelined_map_actions_widen_clean_and_snapshot_allocations() {
        use super::{ObjectState, PipelinedMapAction, allocation_candidate, pipelined_map_action};
        let clean = Some(PipelinedMapAction::Clean);
        assert_eq!(pipelined_map_action(ObjectState::ExistsClean, false), clean);
        assert_eq!(pipelined_map_action(ObjectState::ExistsClean, true), clean);
        assert_eq!(
            pipelined_map_action(ObjectState::Exists, false),
            Some(PipelinedMapAction::None)
        );
        // An absent object is allocated on a snapshot-present image too: the
        // write carries the head SnapContext and needs no clone.
        assert_eq!(
            pipelined_map_action(ObjectState::Nonexistent, true),
            Some(PipelinedMapAction::Allocate)
        );
        assert_eq!(pipelined_map_action(ObjectState::Nonexistent, false), None);
        assert_eq!(pipelined_map_action(ObjectState::Pending, true), None);

        let limit = rustyrbd::MAX_OBJECT_MAP_OBJECTS;
        assert!(allocation_candidate(true, true, 16));
        assert!(allocation_candidate(true, true, limit));
        assert!(!allocation_candidate(false, true, 16), "invalid shortcut");
        assert!(!allocation_candidate(true, false, 16), "parent copy-up");
        assert!(!allocation_candidate(true, true, limit + 1), "map size");
    }

    /// RBDIO-5: a 16-fragment write into one object is one data op on the
    /// serial path; the application's fragments become the object extent's
    /// gather list instead of one write per fragment.
    #[test]
    fn serial_write_sends_one_data_op_per_object_extent() {
        use crate::rados_context::write_data::test_ops;
        let writer = crate::image_api::test_image::writer(64 * 1024, 0);
        let mut writer = writer.lock().unwrap();
        let data: Vec<u8> = (0..64 * 1024).map(|byte| byte as u8).collect();
        let fragments: Vec<&[u8]> = data.chunks(4096).collect();
        assert_eq!(fragments.len(), 16);

        test_ops::clear_ops();
        assert_eq!(writer.write_vectored(0, &fragments), Ok(64 * 1024));
        assert_eq!(
            test_ops::OPS.with(|ops| ops.borrow().clone()),
            vec![test_ops::Op::Trim {
                object: b"data.img.0000000000000000".to_vec(),
                action: "write",
                pieces: 16,
            }]
        );
    }

    /// RBDIO-7: an all-zero write-same pattern is a sparse zero write under
    /// the documented-default-true `rbd_discard_on_zeroed_write_same`; a
    /// non-zero pattern and a disabled option keep the raw writesame.
    #[test]
    fn zeroed_writesame_becomes_a_sparse_zero_write() {
        use crate::rados_context::write_data::test_ops;
        let writer = crate::image_api::test_image::writer(4096, 0);
        let mut writer = writer.lock().unwrap();
        let object = b"data.img.0000000000000000".to_vec();
        let trim = |action: &'static str| test_ops::Op::Trim {
            object: object.clone(),
            action,
            pieces: 0,
        };
        let recorded = || test_ops::OPS.with(|ops| ops.borrow().clone());

        test_ops::clear_ops();
        assert_eq!(writer.writesame(0, 4096, &[0u8; 4]), Ok(4096));
        assert_eq!(recorded(), vec![trim("zero")], "zero pattern is sparse");

        test_ops::clear_ops();
        assert_eq!(writer.writesame(0, 4096, &[0xab, 0xcd]), Ok(4096));
        assert_eq!(recorded(), vec![trim("writesame")], "data pattern");

        test_ops::clear_ops();
        writer.discard_on_zeroed_write_same = false;
        assert_eq!(writer.writesame(0, 4096, &[0u8; 4]), Ok(4096));
        assert_eq!(recorded(), vec![trim("writesame")], "option off");
    }

    /// RBDIO-7: a zero write-same zeroes exactly whatever
    /// `rbd_discard_granularity_bytes` says — the granularity rounds discards,
    /// not zeroes. Stock converts the zero pattern at the public entry only, so
    /// a replayed WriteSame journal event keeps its recorded pattern.
    #[test]
    fn zeroed_writesame_zeroes_exactly_under_a_discard_granularity() {
        use crate::rados_context::write_data::test_ops;
        let handle = crate::image_api::test_image::writer(64 * 1024, 0);
        let mut writer = handle.lock().unwrap();
        writer.discard_granularity = 64 * 1024;
        let object = b"data.img.0000000000000000".to_vec();
        let trim = |action: &'static str| test_ops::Op::Trim {
            object: object.clone(),
            action,
            pieces: 0,
        };
        let recorded = || test_ops::OPS.with(|ops| ops.borrow().clone());
        let layout = std::sync::Arc::clone(&writer.layout);

        // 8 KiB of written data at 4096: the zero plan covers exactly that.
        assert_eq!(
            super::plan_sparse_mutations(&layout, 4096, 8192, Some(false), 0),
            Ok(vec![(0, 4096, 8192, super::SparseMutation::Zero)])
        );
        test_ops::clear_ops();
        assert_eq!(writer.writesame(4096, 8192, &[0u8; 512]), Ok(8192));
        assert_eq!(recorded(), vec![trim("zero")], "exact zero");

        // The same range as a discard stays granularity-rounded.
        test_ops::clear_ops();
        assert_eq!(writer.sparse(4096, 8192, None), Ok(8192));
        assert!(recorded().is_empty(), "a sub-granularity discard skips");

        // Journal replay of a recorded WriteSame event is not converted.
        test_ops::clear_ops();
        assert_eq!(writer.writesame_range(4096, 8192, &[0u8; 512]), Ok(8192));
        assert_eq!(
            recorded(),
            vec![trim("writesame")],
            "replay keeps its pattern"
        );
    }

    /// Variant R refresh-follow (WP-9 step 7R): a peer enables JOURNALING while
    /// this handle already has a loaded format. The refreshed capability plus
    /// the installed cryptor refuse the next DATA write, so the journal never
    /// receives an encrypted handle's plaintext.
    #[test]
    fn refresh_followed_journaling_refuses_encrypted_data_writes() {
        use super::encrypted_journal_data_refused;
        assert!(
            encrypted_journal_data_refused(true, true),
            "loaded format + followed JOURNALING refuses DATA"
        );
        assert!(!encrypted_journal_data_refused(true, false));
        assert!(!encrypted_journal_data_refused(false, true));
        assert!(!encrypted_journal_data_refused(false, false));
    }

    #[test]
    fn journal_policy_suppression_spans_clones_nests_and_restores_on_every_exit() {
        let policy = JournalAcquirePolicy::default();
        assert!(!policy.suppressed());
        // The recovery worker and the admin driver observe the same policy
        // through their own handles, owner and non-owner alike.
        let worker = policy.clone();
        let outer = policy.suppress();
        assert!(worker.suppressed());
        let inner = worker.suppress();
        drop(outer);
        assert!(policy.suppressed(), "an overlapping disable keeps it");
        drop(inner);
        assert!(!worker.suppressed());
        // An early error return and an unwinding panic both restore it.
        let early = |policy: &JournalAcquirePolicy| -> Result<(), i32> {
            let _guard = policy.suppress();
            Err(-libc::ENOENT)
        };
        assert!(early(&policy).is_err());
        assert!(!policy.suppressed());
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = policy.suppress();
            panic!("unwind");
        }));
        assert!(panicked.is_err());
        assert!(!policy.suppressed());
    }

    #[cfg(feature = "experimental-aio")]
    #[test]
    fn pipeline_finalization_batches_rpc_ranges_and_preserves_failures() {
        use super::{FlatImageWriter, ObjectState};
        let mut map =
            crate::object_map_batch::MapTransitions::with_states(&[Some(ObjectState::Pending); 64]);
        let status =
            FlatImageWriter::finish_allocated_ranges(&(0..64).collect::<Vec<_>>(), 0, |range| {
                match map.update(range, ObjectState::Exists, Some(ObjectState::Pending)) {
                    0 => Ok(()),
                    status => Err(status),
                }
            });
        assert_eq!(status, 0);
        assert_eq!(map.calls().len(), 1, "one RPC for 64 adjacent allocations");
        for object in 0..64 {
            assert_eq!(map.state_of(object), Some(ObjectState::Exists));
        }
        let allocated = [0, 1, 2, 3, 7, 8, 10];
        let mut calls = Vec::new();
        let status = FlatImageWriter::finish_allocated_ranges(&allocated, 0, |range| {
            calls.push(range.clone());
            match range.start {
                0 => Err(-libc::EIO),
                7 => Err(-libc::EROFS),
                _ => Ok(()),
            }
        });
        assert_eq!(status, -libc::EIO);
        assert_eq!(calls, [0..4, 7..9, 10..11]);
        calls.clear();
        let status = FlatImageWriter::finish_allocated_ranges(&allocated, -libc::ENOSPC, |range| {
            calls.push(range);
            Ok(())
        });
        assert_eq!(status, -libc::ENOSPC);
        assert!(calls.is_empty(), "failed data must retain PENDING");
        assert_eq!(
            FlatImageWriter::finish_allocated_ranges(&[], 0, |_| panic!("empty write")),
            0
        );
    }

    #[cfg(feature = "experimental-aio")]
    #[test]
    fn striped_pipeline_prepares_every_absent_object_once() {
        use super::{FlatImageWriter, ObjectState};
        let mib = 1024 * 1024;
        for count in [1, 2, 3] {
            let layout = striped_layout(8 * mib * count, count);
            let objects = FlatImageWriter::pipelined_allocation_objects(
                &layout,
                0,
                (4 * mib * count) as usize,
                |_| Some(ObjectState::Nonexistent),
            );
            assert_eq!(objects, (0..count).collect::<Vec<_>>());
            let mixed = FlatImageWriter::pipelined_allocation_objects(
                &layout,
                mib / 2,
                (4 * mib * count) as usize,
                |object| {
                    Some(if object == 1 {
                        ObjectState::Exists
                    } else {
                        ObjectState::Nonexistent
                    })
                },
            );
            // The extra half stripe touches the next object set; existing
            // objects keep their state and repeated stripes are deduplicated.
            let expected: Vec<_> = (0..=count).filter(|object| *object != 1).collect();
            assert_eq!(mixed, expected);
        }
    }

    #[cfg(feature = "experimental-aio")]
    #[test]
    fn striped_pipeline_does_not_allocate_untouched_lanes() {
        use super::{FlatImageWriter, ObjectState};
        let mib = 1024 * 1024;
        let layout = striped_layout(24 * mib, 3);
        // Lane 2 of stripe 0 followed by lane 0 of stripe 1. Lane 1 is
        // untouched, even though its physical object lies between them.
        let objects = FlatImageWriter::pipelined_allocation_objects(
            &layout,
            2 * mib,
            (2 * mib) as usize,
            |_| Some(ObjectState::Nonexistent),
        );
        assert_eq!(objects, [0, 2]);
    }

    #[test]
    fn batched_map_transitions_need_one_striped_free_absent_run() {
        use super::{FlatImageWriter, ObjectState};
        let absent = |_: u64| Some(ObjectState::Nonexistent);
        assert_eq!(
            FlatImageWriter::batchable_object_range(1, 4, 7, absent),
            Some(4..8)
        );
        assert_eq!(
            FlatImageWriter::batchable_object_range(3, 4, 7, absent),
            None
        );
        assert_eq!(
            FlatImageWriter::batchable_object_range(1, 7, 4, absent),
            None
        );
        let mixed = |object: u64| match object {
            5 => Some(ObjectState::Exists),
            _ => Some(ObjectState::Nonexistent),
        };
        assert_eq!(
            FlatImageWriter::batchable_object_range(1, 4, 7, mixed),
            None
        );
        let unknown = |_: u64| None;
        assert_eq!(
            FlatImageWriter::batchable_object_range(1, 4, 7, unknown),
            None
        );
    }

    #[test]
    fn snapshot_name_key_ignores_payload_but_wire_equality_does_not() {
        let first = SnapshotNamespace::Mirror {
            state: 0,
            complete: false,
            peer_uuids: vec![b"peer".to_vec()],
            primary_mirror_uuid: Vec::new(),
            primary_snap_id: u64::MAX,
            last_copied_object_number: 0,
            snap_seqs: Vec::new(),
        };
        let mut complete = first.clone();
        if let SnapshotNamespace::Mirror {
            complete,
            last_copied_object_number,
            ..
        } = &mut complete
        {
            *complete = true;
            *last_copied_object_number = 9;
        }
        assert_ne!(first, complete);
        assert!(snapshot_name_namespace_eq(&first, &complete));
        let group = |id| SnapshotNamespace::Group {
            pool: id,
            group_id: vec![id as u8],
            group_snapshot_id: Vec::new(),
        };
        assert!(snapshot_name_namespace_eq(&group(1), &group(2)));
        assert!(snapshot_name_namespace_eq(
            &SnapshotNamespace::Unknown(8),
            &SnapshotNamespace::Unknown(9)
        ));
        assert!(!snapshot_name_namespace_eq(
            &first,
            &SnapshotNamespace::User
        ));
        assert!(!snapshot_name_namespace_eq(&first, &group(1)));
    }
    use super::{
        CommittedUpdate, DEFAULT_DISCARD_GRANULARITY, FEATURE_DATA_POOL, FEATURE_DEEP_FLATTEN,
        FEATURE_EXCLUSIVE_LOCK, FEATURE_FAST_DIFF, FEATURE_JOURNALING, FEATURE_LAYERING,
        FEATURE_MIGRATING, FEATURE_NON_PRIMARY, FEATURE_OBJECT_MAP, FEATURE_OPERATIONS,
        FEATURE_STRIPINGV2, FEATURES_ALL, ImageLayout, OwnerAcquireError, SparseMutation,
        WriterCapabilities, align_discard, copyup_wanted, encrypted_chunk_len, encrypted_trim_end,
        encrypted_unit_plaintext, extend_materialized_prefix, fill_pattern, first_mismatch,
        journal_admission, local_try_completion, operations_disabled, plan_sparse_mutations,
        rebuild_partial_tail, refresh_cached_config, snapshot_name_namespace_eq,
        sparsify_tail_start, validate_sparse_size, visit_trimmed_objects,
    };
    use crate::image_owner::{PreparationCleanup, rollback_preparation};
    use crate::parent_read::ParentCoverage;
    use rustyrbd::{ImageHeader, SnapshotNamespace, StripeGeometry};

    mod feature_update {
        use super::super::{
            FeatureRefreshAction, FeatureUpdateIo, feature_refresh_action, feature_update_disable,
            feature_update_enable,
        };
        use crate::rados_context::set_flags_payload;
        use opwire::NOSNAP;

        const HEAD: u64 = NOSNAP;
        const E: u64 = 4;
        const O: u64 = 8;
        const F: u64 = 16;
        const J: u64 = 64;
        const DF: u64 = 32;

        #[derive(Debug, Clone, PartialEq, Eq)]
        enum Event {
            SetFlags(u64, u64, u64),
            SetFeatures(u64, u64),
            ResizeMap(u64, u64),
            RemoveMap(u64),
            JournalCreate,
            JournalCleanup,
            JournalOpen,
            JournalMirrorStage,
            JournalDisable,
        }

        /// Recording fake provider: fixed per-version object counts and
        /// optional failure at one event index.
        #[derive(Default)]
        struct Fake {
            events: Vec<Event>,
            counts: Vec<(u64, u64)>,
            fail_at: Option<usize>,
            fail_status: i32,
            /// Like the real snapshot query: a count read after any header
            /// mutation fails because the head observation is outdated.
            stale_after_mutation: bool,
            /// Status returned by the JOURNALING disable mirror stage.
            mirror_stage_status: i32,
            /// Status returned by the JOURNALING disable close/remove.
            journal_disable_status: i32,
        }
        impl Fake {
            fn with_counts(counts: &[(u64, u64)]) -> Self {
                Self {
                    counts: counts.to_vec(),
                    ..Self::default()
                }
            }
            fn failing(self, at: usize, status: i32) -> Self {
                Self {
                    fail_at: Some(at),
                    fail_status: status,
                    ..self
                }
            }
        }
        impl FeatureUpdateIo for Fake {
            fn set_flags(&mut self, snapshot_id: u64, value: u64, mask: u64) -> i32 {
                self.record(Event::SetFlags(snapshot_id, value, mask))
            }
            fn set_features(&mut self, new_features: u64, mask: u64) -> i32 {
                self.record(Event::SetFeatures(new_features, mask))
            }
            fn resize_map_version(&mut self, snapshot_id: u64, object_count: u64) -> i32 {
                self.record(Event::ResizeMap(snapshot_id, object_count))
            }
            fn remove_map_version(&mut self, snapshot_id: u64) -> i32 {
                self.record(Event::RemoveMap(snapshot_id))
            }
            fn version_object_count(&mut self, snapshot_id: u64) -> Result<u64, i32> {
                if self.stale_after_mutation && !self.events.is_empty() {
                    return Err(-libc::EAGAIN);
                }
                self.counts
                    .iter()
                    .find(|(id, _)| *id == snapshot_id)
                    .map(|(_, count)| *count)
                    .ok_or(-libc::EIO)
            }
            fn journal_enable_prepare(&mut self) -> i32 {
                self.record(Event::JournalCreate)
            }
            fn journal_enable_cleanup(&mut self) -> i32 {
                self.record(Event::JournalCleanup)
            }
            fn journal_enable_finish(&mut self) -> i32 {
                self.record(Event::JournalOpen)
            }
            fn journal_disable_mirror_stage(&mut self) -> i32 {
                self.record(Event::JournalMirrorStage);
                self.mirror_stage_status
            }
            fn journal_disable_prepare(&mut self) -> i32 {
                self.record(Event::JournalDisable);
                self.journal_disable_status
            }
        }
        impl Fake {
            fn record(&mut self, event: Event) -> i32 {
                // One-shot failure: a failed call is not recorded.
                if self.fail_at.is_some_and(|at| self.events.len() == at) {
                    self.fail_at = None;
                    return self.fail_status;
                }
                self.events.push(event);
                0
            }
        }

        const COUNTS: [(u64, u64); 3] = [(HEAD, 4), (11, 2), (12, 1)];

        #[test]
        fn enable_object_map_reads_snapshot_counts_before_the_first_header_mutation() {
            let mut fake = Fake {
                stale_after_mutation: true,
                ..Fake::with_counts(&COUNTS)
            };
            assert_eq!(feature_update_enable(&mut fake, 5, O | F, &[11, 12]), 0);
            assert!(fake.events.contains(&Event::ResizeMap(12, 1)));
        }

        #[test]
        fn enable_object_map_count_failure_leaves_no_durable_step() {
            let mut fake = Fake::with_counts(&[(HEAD, 4)]);
            assert_eq!(
                feature_update_enable(&mut fake, 5, O | F, &[11]),
                -libc::EIO
            );
            assert!(fake.events.is_empty());
        }

        #[test]
        fn enable_object_map_writes_flags_features_and_maps_in_order() {
            let mut fake = Fake::with_counts(&COUNTS);
            let status = feature_update_enable(&mut fake, 5, O | F, &[11, 12]);
            assert_eq!(status, 0);
            assert_eq!(
                fake.events,
                [
                    // Invalid flags on HEAD and every snapshot first.
                    Event::SetFlags(HEAD, 3, 3),
                    Event::SetFlags(11, 3, 3),
                    Event::SetFlags(12, 3, 3),
                    // Feature mask update: new set 29, class mask 28.
                    Event::SetFeatures(29, 28),
                    // Per-version map creation with that version's count.
                    Event::ResizeMap(HEAD, 4),
                    Event::ResizeMap(11, 2),
                    Event::ResizeMap(12, 1),
                ]
            );
        }

        #[test]
        fn enable_exclusive_lock_only_writes_the_feature_mask() {
            let mut fake = Fake::with_counts(&COUNTS);
            assert_eq!(feature_update_enable(&mut fake, 1, E, &[11]), 0);
            assert_eq!(fake.events, [Event::SetFeatures(5, E)]);
        }

        #[test]
        fn enable_fast_diff_interlocks_object_map_and_requires_the_lock() {
            let mut fake = Fake::with_counts(&COUNTS);
            assert_eq!(feature_update_enable(&mut fake, 4, F, &[]), 0);
            assert_eq!(
                fake.events,
                [
                    Event::SetFlags(HEAD, 3, 3),
                    Event::SetFeatures(28, 28),
                    Event::ResizeMap(HEAD, 4),
                ]
            );
            // Without the exclusive lock the resulting set is refused before
            // any durable step.
            let mut refused = Fake::with_counts(&COUNTS);
            assert_eq!(
                feature_update_enable(&mut refused, 1, F, &[]),
                -libc::EINVAL
            );
            assert!(refused.events.is_empty());
        }

        #[test]
        fn enable_object_map_without_a_prior_map_skips_nothing_and_concurrent_bits_drop() {
            let mut fake = Fake::with_counts(&COUNTS);
            // A concurrent owner already enabled fast-diff: the re-derived
            // request keeps only object-map, interlocked back to both.
            assert_eq!(feature_update_enable(&mut fake, 5 | F, O, &[]), 0);
            assert_eq!(
                fake.events,
                [
                    Event::SetFlags(HEAD, 3, 3),
                    Event::SetFeatures(29, 28),
                    Event::ResizeMap(HEAD, 4),
                ]
            );
        }

        #[test]
        fn disable_object_map_removes_maps_before_header_updates() {
            let mut fake = Fake::with_counts(&COUNTS);
            let status = feature_update_disable(&mut fake, 29, O | F, &[11, 12]);
            assert_eq!(status, 0);
            assert_eq!(
                fake.events,
                [
                    Event::RemoveMap(HEAD),
                    Event::RemoveMap(11),
                    Event::RemoveMap(12),
                    // New set 5; class mask gains the interlocked bits.
                    Event::SetFeatures(5, 88),
                    Event::SetFlags(HEAD, 0, 3),
                    Event::SetFlags(11, 0, 3),
                    Event::SetFlags(12, 0, 3),
                ]
            );
        }

        #[test]
        fn disable_fast_diff_alone_removes_both_features_and_maps() {
            let mut fake = Fake::with_counts(&COUNTS);
            assert_eq!(feature_update_disable(&mut fake, 28, F, &[]), 0);
            assert_eq!(
                fake.events,
                [
                    Event::RemoveMap(HEAD),
                    Event::SetFeatures(4, 88),
                    Event::SetFlags(HEAD, 0, 3),
                ]
            );
        }

        #[test]
        fn disable_deep_flatten_only_writes_the_feature_mask() {
            let mut fake = Fake::with_counts(&COUNTS);
            assert_eq!(feature_update_disable(&mut fake, 61, DF, &[]), 0);
            assert_eq!(fake.events, [Event::SetFeatures(29, DF)]);
        }

        #[test]
        fn disable_exclusive_lock_refused_while_map_or_journaling_remain() {
            for current in [29u64, E | J] {
                let mut fake = Fake::with_counts(&COUNTS);
                assert_eq!(
                    feature_update_disable(&mut fake, current, E, &[]),
                    -libc::EINVAL
                );
                assert!(fake.events.is_empty());
            }
            // With only the exclusive lock the disable commits.
            let mut fake = Fake::with_counts(&COUNTS);
            assert_eq!(feature_update_disable(&mut fake, 5, E, &[]), 0);
            assert_eq!(fake.events, [Event::SetFeatures(1, E | O | F | J)]);
        }

        #[test]
        fn disable_tries_every_map_removal_before_reporting() {
            // HEAD removal fails and is reported, but the snapshot removals
            // are still attempted; the header updates do not run.
            let mut fake = Fake::with_counts(&COUNTS).failing(0, -libc::EIO);
            assert_eq!(
                feature_update_disable(&mut fake, 29, O | F, &[11, 12]),
                -libc::EIO
            );
            assert_eq!(fake.events, [Event::RemoveMap(11), Event::RemoveMap(12)]);
        }

        #[test]
        fn enable_failure_after_flags_is_repaired_by_the_second_identical_call() {
            // set_features fails: the flag writes stay, the mask and maps do
            // not change.
            let mut fake = Fake::with_counts(&COUNTS).failing(3, -libc::ENOSPC);
            assert_eq!(
                feature_update_enable(&mut fake, 5, O | F, &[11, 12]),
                -libc::ENOSPC
            );
            assert_eq!(
                fake.events,
                [
                    Event::SetFlags(HEAD, 3, 3),
                    Event::SetFlags(11, 3, 3),
                    Event::SetFlags(12, 3, 3),
                ]
            );
            // The second identical call re-runs the sequence from the
            // durable state and completes it: a consistent state stock
            // accepts (features 29, invalid flags, fresh maps).
            let mut retry = Fake::with_counts(&COUNTS);
            assert_eq!(feature_update_enable(&mut retry, 5, O | F, &[11, 12]), 0);
            assert_eq!(
                retry.events,
                [
                    Event::SetFlags(HEAD, 3, 3),
                    Event::SetFlags(11, 3, 3),
                    Event::SetFlags(12, 3, 3),
                    Event::SetFeatures(29, 28),
                    Event::ResizeMap(HEAD, 4),
                    Event::ResizeMap(11, 2),
                    Event::ResizeMap(12, 1),
                ]
            );
        }

        #[test]
        fn enable_failure_after_map_resize_reports_and_disable_repairs() {
            // The first map resize fails after the flags and mask committed.
            let mut fake = Fake::with_counts(&COUNTS).failing(4, -libc::EIO);
            assert_eq!(
                feature_update_enable(&mut fake, 5, O | F, &[11, 12]),
                -libc::EIO
            );
            assert_eq!(
                fake.events,
                [
                    Event::SetFlags(HEAD, 3, 3),
                    Event::SetFlags(11, 3, 3),
                    Event::SetFlags(12, 3, 3),
                    Event::SetFeatures(29, 28),
                ]
            );
            // The partial state (features 29, invalid flags, absent maps) is
            // what a rebuild repairs; a later disable removes the (absent)
            // maps, restores the mask and clears the flags: consistent again.
            let mut repair = Fake::with_counts(&COUNTS);
            assert_eq!(feature_update_disable(&mut repair, 29, O | F, &[11, 12]), 0);
            assert_eq!(
                repair.events,
                [
                    Event::RemoveMap(HEAD),
                    Event::RemoveMap(11),
                    Event::RemoveMap(12),
                    Event::SetFeatures(5, 88),
                    Event::SetFlags(HEAD, 0, 3),
                    Event::SetFlags(11, 0, 3),
                    Event::SetFlags(12, 0, 3),
                ]
            );
        }

        #[test]
        fn enable_journaling_creates_opens_and_sets_the_mask_in_order() {
            let mut fake = Fake::with_counts(&COUNTS);
            assert_eq!(feature_update_enable(&mut fake, E, J, &[]), 0);
            assert_eq!(
                fake.events,
                [
                    Event::JournalCreate,
                    Event::SetFeatures(E | J, J),
                    Event::JournalOpen,
                ]
            );
        }

        #[test]
        fn enable_journaling_includes_the_exclusive_lock() {
            let mut fake = Fake::with_counts(&COUNTS);
            assert_eq!(feature_update_enable(&mut fake, 0, J, &[]), 0);
            assert_eq!(
                fake.events,
                [
                    Event::JournalCreate,
                    Event::SetFeatures(E | J, E | J),
                    Event::JournalOpen,
                ]
            );
        }

        #[test]
        fn enable_journaling_create_failure_stops_before_the_mask() {
            let mut fake = Fake::with_counts(&COUNTS).failing(0, -libc::EIO);
            assert_eq!(feature_update_enable(&mut fake, E, J, &[]), -libc::EIO);
            // The create step owns its partial cleanup; the executor neither
            // sets the feature mask nor opens a session.
            assert!(fake.events.is_empty());
        }

        #[test]
        fn enable_journaling_set_features_failure_removes_the_journal() {
            let mut fake = Fake::with_counts(&COUNTS).failing(1, -libc::EIO);
            assert_eq!(feature_update_enable(&mut fake, E, J, &[]), -libc::EIO);
            assert_eq!(fake.events, [Event::JournalCreate, Event::JournalCleanup]);
        }

        #[test]
        fn disable_journaling_closes_and_removes_before_clearing_the_bit() {
            let mut fake = Fake::with_counts(&COUNTS);
            assert_eq!(feature_update_disable(&mut fake, E | J, J, &[]), 0);
            assert_eq!(
                fake.events,
                [
                    Event::JournalMirrorStage,
                    Event::JournalDisable,
                    Event::SetFeatures(E, O | F | J)
                ]
            );
        }

        #[test]
        fn disable_journaling_remove_failure_keeps_the_bit() {
            let mut fake = Fake::with_counts(&COUNTS);
            fake.journal_disable_status = -libc::EIO;
            assert_eq!(feature_update_disable(&mut fake, E | J, J, &[]), -libc::EIO);
            // The removal failed before the mask update; JOURNALING stays set.
            assert_eq!(
                fake.events,
                [Event::JournalMirrorStage, Event::JournalDisable]
            );
        }

        #[test]
        fn disable_journaling_veto_changes_nothing_and_keeps_the_session() {
            // IMAGE + ENABLED + JOURNAL: the mirror stage vetoes with
            // -EINVAL. The session is not closed (no JournalDisable) and the
            // feature bit is unchanged (no SetFeatures).
            let mut fake = Fake::with_counts(&COUNTS);
            fake.mirror_stage_status = -libc::EINVAL;
            assert_eq!(
                feature_update_disable(&mut fake, E | J, J, &[]),
                -libc::EINVAL
            );
            assert_eq!(fake.events, [Event::JournalMirrorStage]);
        }

        #[test]
        fn disable_journaling_pool_mode_read_error_is_returned_unchanged() {
            // A pool-mode read error is returned (veto by failure); nothing
            // was changed yet, so the session stays open and the bit is
            // untouched.
            let mut fake = Fake::with_counts(&COUNTS);
            fake.mirror_stage_status = -libc::EIO;
            assert_eq!(feature_update_disable(&mut fake, E | J, J, &[]), -libc::EIO);
            assert_eq!(fake.events, [Event::JournalMirrorStage]);
        }

        #[test]
        fn disable_journaling_mirror_stage_failure_is_ignored_and_bit_cleared() {
            // The internal mirror disable failure is logged and ignored by the
            // stage (it returns 0 after the veto), so the request continues:
            // the session closes, the journal is removed, and the bit is
            // cleared.
            let mut fake = Fake::with_counts(&COUNTS);
            assert_eq!(feature_update_disable(&mut fake, E | J, J, &[]), 0);
            assert_eq!(
                fake.events,
                [
                    Event::JournalMirrorStage,
                    Event::JournalDisable,
                    Event::SetFeatures(E, O | F | J)
                ]
            );
        }

        #[test]
        fn disable_journaling_absent_journal_header_is_success() {
            // The journal remove tolerates a missing header (-ENOENT = 0): the
            // bit is cleared. Here the image also carries OBJECT_MAP, so the
            // cleared mask keeps it.
            let mut fake = Fake::with_counts(&COUNTS);
            assert_eq!(feature_update_disable(&mut fake, E | J | O, J, &[]), 0);
            assert_eq!(
                fake.events,
                [
                    Event::JournalMirrorStage,
                    Event::JournalDisable,
                    Event::SetFeatures(E | O, O | F | J)
                ]
            );
        }

        #[test]
        fn set_flags_payload_is_value_mask_and_version() {
            let payload = set_flags_payload(3, 3, HEAD);
            assert_eq!(
                payload,
                [
                    3, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 254, 255, 255, 255, 255, 255,
                    255, 255
                ]
            );
            let snapshot = set_flags_payload(0, 1, 12);
            assert_eq!(&snapshot[..8], &0u64.to_le_bytes());
            assert_eq!(&snapshot[8..16], &1u64.to_le_bytes());
            assert_eq!(&snapshot[16..], &12u64.to_le_bytes());
        }

        #[test]
        fn refresh_action_follows_ownership_and_feature_state() {
            // Map newly present: load only on a retained header owner.
            assert_eq!(
                feature_refresh_action(true, false, true),
                Some(FeatureRefreshAction::LoadMap)
            );
            assert_eq!(feature_refresh_action(false, false, true), None);
            assert_eq!(feature_refresh_action(true, true, true), None);
            // Map gone: drop only a retained map.
            assert_eq!(
                feature_refresh_action(true, true, false),
                Some(FeatureRefreshAction::DropMap)
            );
            assert_eq!(feature_refresh_action(true, false, false), None);
            assert_eq!(feature_refresh_action(false, false, false), None);
        }
    }

    #[test]
    fn object_cstr_is_the_terminated_name_and_reuses_the_buffer() {
        use super::object_cstr;
        let layout = striped_layout(1 << 30, 1);
        let mut name = Vec::new();
        let first = object_cstr(&layout, 0xabc, &mut name).unwrap().to_owned();
        assert_eq!(first.to_bytes(), b"rbd_data.rollback.0000000000000abc");
        let pointer = name.as_ptr();
        let second = object_cstr(&layout, 7, &mut name).unwrap().to_owned();
        assert_eq!(second.to_bytes(), b"rbd_data.rollback.0000000000000007");
        assert_eq!(name.as_ptr(), pointer, "second name reallocated");
    }

    /// Per-extent name cost of a write (old: CString copy of the name; new:
    /// terminator in the reused buffer) and the uncontended writer-mutex
    /// round trip the admit path pays.
    /// `cargo test -p rbd-ffi --features experimental-aio,experimental-write --release -- --ignored write_path_micro --nocapture`
    #[test]
    #[ignore = "T4: micro benchmark"]
    fn write_path_micro_name_and_writer_mutex() {
        use super::object_cstr;
        use std::ffi::CString;
        const N: u32 = 2_000_000;
        let layout = striped_layout(1 << 30, 1);
        let mut name = Vec::new();
        let start = std::time::Instant::now();
        for number in 0..N {
            layout.write_object_name(u64::from(number), &mut name);
            let object = CString::new(name.as_slice()).unwrap();
            std::hint::black_box(&object);
        }
        let old = start.elapsed().as_nanos() as f64 / f64::from(N);
        let start = std::time::Instant::now();
        for number in 0..N {
            let object = object_cstr(&layout, u64::from(number), &mut name).unwrap();
            std::hint::black_box(object);
        }
        let new = start.elapsed().as_nanos() as f64 / f64::from(N);
        println!("object name per extent: CString copy {old:.1} ns, reused buffer {new:.1} ns");
        let mutex = std::sync::Mutex::new(0_u64);
        let start = std::time::Instant::now();
        for _ in 0..N {
            *std::hint::black_box(&mutex).lock().unwrap() += 1;
        }
        println!(
            "writer mutex uncontended lock+unlock: {:.1} ns",
            start.elapsed().as_nanos() as f64 / f64::from(N)
        );
    }

    fn striped_layout(size: u64, stripe_count: u64) -> ImageLayout {
        let header = ImageHeader {
            order: 22,
            size,
            features: (1 << 1) | 1,
            incompatible_features: (1 << 1) | 1,
            object_prefix: b"rbd_data.rollback".to_vec(),
            data_pool_id: -1,
        };
        ImageLayout::from_header_with_stripe(
            &header,
            Some(StripeGeometry {
                unit: 1024 * 1024,
                count: stripe_count,
            }),
        )
        .unwrap()
    }

    fn striped_layout_unit(size: u64, unit: u64, count: u64) -> ImageLayout {
        let header = ImageHeader {
            order: 22,
            size,
            features: (1 << 1) | 1,
            incompatible_features: (1 << 1) | 1,
            object_prefix: b"rbd_data.deep_copy".to_vec(),
            data_pool_id: -1,
        };
        ImageLayout::from_header_with_stripe(&header, Some(StripeGeometry { unit, count })).unwrap()
    }

    #[test]
    fn encrypted_stripe_refusal_follows_stock_alignment_rule() {
        let mib = 1 << 20;
        // Sub-sector stripe units cannot be encrypted below striping.
        for unit in [512, 2048] {
            assert_eq!(
                super::encrypted_stripe_refused(&striped_layout_unit(64 * mib, unit, 2), 4096),
                Err(-libc::EINVAL)
            );
        }
        assert_eq!(
            super::encrypted_stripe_refused(&striped_layout_unit(64 * mib, 4096, 2), 4096),
            Ok(())
        );
        assert_eq!(
            super::encrypted_stripe_refused(&striped_layout_unit(64 * mib, 8192, 4), 4096),
            Ok(())
        );
        // No striping: whole objects, never refused.
        assert_eq!(
            super::encrypted_stripe_refused(&striped_layout_unit(64 * mib, 4 * mib, 1), 4096),
            Ok(())
        );
    }

    #[test]
    fn copy_head_object_count_is_stripe_set_based_not_div_ceil() {
        // WP-4 C: `finish_copy_data` sizes the map to the layout's object count
        // at the highest copied extent. For a striped layout (unit < object
        // size, count > 1) that count is stripe-set based: one set is
        // `object_size * count` bytes, and a partial set occupies one object per
        // stripe unit it reaches. That differs from the old
        // `ceil(extent / object_size)`, which under-sizes the map.
        let object_size = 1u64 << 22; // order 22
        let unit = 64 * 1024;
        let count = 4u64;
        let set = object_size * count; // 16 MiB per stripe set
        let formula = |size: u64| (size / set) * count + (size % set).div_ceil(unit).min(count);
        for size in [
            unit * 2,       // two units of the first set
            unit * 4,       // one full turn (all four objects)
            unit * 5,       // into the second turn
            set,            // exact set boundary
            set + unit * 2, // a set plus a partial tail
            set * 3 - unit, // a shrinking size inside the last set
        ] {
            let layout = striped_layout_unit(size, unit, count);
            let expected = layout.clone().with_image_size(size).object_count();
            assert_eq!(expected, formula(size), "stripe-set object count at {size}");
        }
        // The old `div_ceil(object_size)` under-counts the stripe-set objects the
        // data occupies, so the fix changes the result at these sizes.
        for size in [unit * 2, unit * 4, set + unit * 2] {
            assert_ne!(
                formula(size),
                size.div_ceil(object_size),
                "striped count must differ from ceil(size/object_size) at {size}"
            );
        }
        // `with_image_size` on a larger captured layout clips the count down,
        // which is how the final trim resizes the map to the final size.
        let captured = striped_layout_unit(set * 5, unit, count);
        let trimmed = captured.clone().with_image_size(set + unit * 2);
        assert_eq!(
            trimmed.object_count(),
            striped_layout_unit(set + unit * 2, unit, count).object_count()
        );
    }

    #[test]
    fn encrypted_trim_preserves_only_objects_with_a_visible_prefix() {
        let header = ImageHeader {
            order: 22,
            size: 4096,
            features: 3,
            incompatible_features: 3,
            object_prefix: b"rbd_data.crypto_tail".to_vec(),
            data_pool_id: -1,
        };
        let layout = ImageLayout::from_header_with_stripe(
            &header,
            Some(StripeGeometry {
                unit: 512,
                count: 2,
            }),
        )
        .unwrap();
        let tail = (layout.clone(), 4096);
        let visible_end = 529;
        let first = layout.object_prefix_end(0, visible_end);
        let second = layout.object_prefix_end(1, visible_end);
        assert_eq!((first, second), (512, 17));
        assert_eq!(encrypted_trim_end(Some(&tail), 0, first), 2048);
        assert_eq!(encrypted_trim_end(Some(&tail), 1, second), 2048);
        assert_eq!(encrypted_trim_end(Some(&tail), 1, 0), 0);
        assert_eq!(encrypted_trim_end(None, 1, second), second);
    }

    #[test]
    fn rebuild_trim_preserves_every_surviving_stripe_prefix() {
        let mib = 1024 * 1024;
        let cases = [
            (14 * mib + mib / 2, vec![(3, mib), (4, mib), (5, mib / 2)]),
            (22 * mib, vec![(4, 3 * mib), (5, 3 * mib)]),
            (24 * mib, vec![]),
            (0, vec![]),
        ];
        for (size, expected) in cases {
            assert_eq!(
                rebuild_partial_tail(&striped_layout(size, 3)).collect::<Vec<_>>(),
                expected
            );
        }
        assert_eq!(
            rebuild_partial_tail(&striped_layout(5 * mib, 1)).collect::<Vec<_>>(),
            vec![(1, mib)]
        );
    }

    #[test]
    fn resize_parent_copyup_prefix_tracks_physical_child_geometry_and_crypto_units() {
        let mib = 1024 * 1024;
        for count in [0, 1, 2, 3] {
            let header = ImageHeader {
                order: 22,
                size: 8 * mib * count.max(1),
                features: 1 | if count == 0 { 0 } else { 1 << 1 },
                incompatible_features: 1 | if count == 0 { 0 } else { 1 << 1 },
                object_prefix: b"rbd_data.rollback".to_vec(),
                data_pool_id: -1,
            };
            let stripe = (count != 0).then_some(StripeGeometry {
                unit: mib,
                count: count.max(1),
            });
            let layout = ImageLayout::from_header_with_stripe(&header, stripe).unwrap();
            let mut end = 0usize;
            let mut object_offset = 0;
            while object_offset < layout.object_size() {
                let Some((logical, span)) =
                    layout.object_span(0, object_offset, layout.object_size() - object_offset)
                else {
                    break;
                };
                if logical >= 4 * mib {
                    break;
                }
                let inherited = span.min(4 * mib - logical) as usize;
                extend_materialized_prefix(
                    &mut end,
                    object_offset as usize,
                    ParentCoverage {
                        data_end: inherited,
                        object_present: true,
                    },
                    512,
                )
                .unwrap();
                object_offset += span;
            }
            let expected = match count {
                0 | 1 => 4 * mib,
                2 | 3 => 2 * mib,
                _ => unreachable!(),
            } as usize;
            assert_eq!(end, expected, "stripe_count={count}");
        }

        let mut end = 0;
        let marker = ParentCoverage {
            data_end: 0,
            object_present: true,
        };
        extend_materialized_prefix(&mut end, 0, marker, 512).unwrap();
        assert_eq!(end, 0);
        assert!(marker.object_present);
        assert_eq!(
            extend_materialized_prefix(
                &mut end,
                0,
                ParentCoverage {
                    data_end: 513,
                    object_present: true,
                },
                512,
            ),
            Ok(())
        );
        assert_eq!(end, 1024);
    }

    #[test]
    fn striped_resize_visits_only_tail_objects_across_sets() {
        let mib = 1024 * 1024;
        let layout = striped_layout(38 * mib, 3);
        let mut visited = Vec::new();
        visit_trimmed_objects(&layout, 10 * mib + mib / 2, |number, end| {
            visited.push((number, end));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            visited
                .iter()
                .map(|(number, _)| *number)
                .collect::<Vec<_>>(),
            [10, 9, 8, 7, 6, 5, 4, 3, 2, 1]
        );
        assert!(visited.iter().all(|(_, end)| *end < 4 * mib));

        let mut tiny_shrink = Vec::new();
        visit_trimmed_objects(&layout, 37 * mib, |number, end| {
            tiny_shrink.push((number, end));
            Ok(())
        })
        .unwrap();
        assert_eq!(tiny_shrink, [(10, 0)]);
    }

    #[test]
    fn striped_resize_handles_wrapped_positions_and_noop_sizes() {
        let mib = 1024 * 1024;
        let layout = striped_layout(10 * mib, 3);
        let mut wrapped = Vec::new();
        visit_trimmed_objects(&layout, 5 * mib / 2, |number, _| {
            wrapped.push(number);
            Ok(())
        })
        .unwrap();
        assert_eq!(wrapped, [2, 1, 0]);

        for logical_end in [layout.image_size(), layout.image_size() + 1] {
            let mut visited = Vec::new();
            visit_trimmed_objects(&layout, logical_end, |number, _| {
                visited.push(number);
                Ok(())
            })
            .unwrap();
            assert!(visited.is_empty());
        }
    }

    #[test]
    fn local_try_completion_never_grants_ownership_and_preserves_other_errors() {
        for status in [0, 1, -libc::EBUSY, -libc::EAGAIN] {
            assert_eq!(
                local_try_completion(status, false, -libc::EROFS),
                Err(-libc::EROFS)
            );
            assert_eq!(
                local_try_completion(status, false, -crate::rados_context::CEPH_EBLOCKLISTED),
                Err(-crate::rados_context::CEPH_EBLOCKLISTED)
            );
            assert_eq!(local_try_completion(status, true, -libc::EROFS), Ok(()));
        }
        for status in [-libc::EIO, -libc::ESHUTDOWN] {
            for owned in [false, true] {
                assert_eq!(
                    local_try_completion(status, owned, -libc::EROFS),
                    Err(status)
                );
            }
        }
    }

    #[test]
    fn unknown_operation_features_disable_forwarded_metadata_admission() {
        assert!(!operations_disabled(None));
        for known in 0..=0x0f {
            assert!(!operations_disabled(Some(known)));
        }
        for unknown in [0x10, 0x20, 1u64 << 63] {
            assert!(operations_disabled(Some(unknown)));
            assert!(operations_disabled(Some(unknown | 0x0f)));
        }
    }

    #[test]
    fn failed_mutation_suppresses_outer_publication_but_refresh_failure_does_not() {
        let calls = std::cell::Cell::new(0);
        let publish = || {
            calls.set(calls.get() + 1);
            -libc::EPERM
        };
        let failed = CommittedUpdate {
            mutation_status: -libc::EIO,
            refresh_status: -libc::EAGAIN,
        };
        assert_eq!(failed.finish(publish), -libc::EIO);
        assert_eq!(calls.get(), 0);
        let refreshed = CommittedUpdate {
            mutation_status: 0,
            refresh_status: -libc::EAGAIN,
        };
        assert_eq!(refreshed.finish(publish), -libc::EPERM);
        assert_eq!(calls.get(), 1);
        let refreshed = CommittedUpdate {
            mutation_status: 0,
            refresh_status: -libc::EAGAIN,
        };
        assert_eq!(
            refreshed.finish(|| {
                calls.set(calls.get() + 1);
                0
            }),
            -libc::EAGAIN
        );
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn failed_post_commit_config_refresh_preserves_cached_value_and_reports_error() {
        let mut cached = 4096;
        assert_eq!(
            refresh_cached_config(&mut cached, || Err(-libc::EIO)),
            Err(-libc::EIO)
        );
        assert_eq!(cached, 4096, "failed load must not install partial config");
        assert_eq!(refresh_cached_config(&mut cached, || Ok(8192)), Ok(()));
        assert_eq!(cached, 8192);

        let order = std::cell::RefCell::new(Vec::new());
        let committed = CommittedUpdate {
            mutation_status: 0,
            refresh_status: 0,
        };
        assert_eq!(
            committed.finish_after_notify(
                || {
                    order.borrow_mut().push("notify");
                    0
                },
                || {
                    order.borrow_mut().push("refresh");
                    Err(-libc::EIO)
                },
            ),
            -libc::EIO
        );
        assert_eq!(*order.borrow(), ["notify", "refresh"]);

        let order = std::cell::RefCell::new(Vec::new());
        let committed = CommittedUpdate {
            mutation_status: 0,
            refresh_status: 0,
        };
        assert_eq!(
            committed.finish_after_notify(
                || {
                    order.borrow_mut().push("notify");
                    -libc::EPERM
                },
                || {
                    order.borrow_mut().push("refresh");
                    Ok(())
                },
            ),
            -libc::EPERM
        );
        assert_eq!(*order.borrow(), ["notify"]);
    }

    #[test]
    fn sparse_tail_keeps_every_nonzero_byte_and_the_partial_chunk() {
        assert_eq!(sparsify_tail_start(&[], 4096), Some(0));
        assert_eq!(sparsify_tail_start(&[0; 8192], 4096), Some(0));
        for last in [0, 1, 4095, 4096, 8191] {
            let mut data = vec![0; 8192];
            data[last] = 7;
            let expected = if last < 4096 { Some(4096) } else { None };
            assert_eq!(sparsify_tail_start(&data, 4096), expected);
            if let Some(end) = expected {
                assert!(end > last);
                assert!(data[end..].iter().all(|byte| *byte == 0));
            }
        }
        let mut short = vec![0; 6000];
        short[1] = 1;
        assert_eq!(sparsify_tail_start(&short, 4096), Some(4096));
    }

    #[test]
    fn a_discard_without_granularity_keeps_its_range() {
        assert_eq!(align_discard(128, 512, 4096, 0), Some((128, 512)));
    }

    #[test]
    fn a_featureless_v1_discard_classifies_whole_tail_and_interior() {
        // A featureless format-1 head (order 22, three objects, 12-hex names):
        // the discard rules of a featureless image under the v1 layout.
        let obj = 4 * 1024 * 1024u64;
        let header = ImageHeader {
            order: 22,
            size: 3 * obj,
            features: 0,
            incompatible_features: 0,
            object_prefix: b"rb.9.8.7".to_vec(),
            data_pool_id: -1,
        };
        let layout = ImageLayout::from_header(&header)
            .unwrap()
            .with_legacy_object_names();
        // Whole-object discard: the object is removed.
        assert_eq!(
            plan_sparse_mutations(&layout, 0, obj, None, 0).unwrap(),
            vec![(0, 0, obj, SparseMutation::Remove)]
        );
        // Tail discard (a partial range that reaches the object end): truncate.
        assert_eq!(
            plan_sparse_mutations(&layout, obj + obj / 2, obj / 2, None, 0).unwrap(),
            vec![(1, obj / 2, obj / 2, SparseMutation::Truncate)]
        );
        // Interior discard with `rbd_skip_partial_discard` (granularity = the
        // object): the sub-object range is skipped and the data is retained.
        assert!(
            plan_sparse_mutations(&layout, obj + obj / 4, obj / 4, None, obj)
                .unwrap()
                .is_empty()
        );
        // Interior discard without it (granularity 0): the range is zeroed.
        assert_eq!(
            plan_sparse_mutations(&layout, obj + obj / 4, obj / 4, None, 0).unwrap(),
            vec![(1, obj / 4, obj / 4, SparseMutation::Zero)]
        );
        // The data objects keep the format-1 12-hex names.
        let mut name = Vec::new();
        layout.write_object_name(1, &mut name);
        assert_eq!(name, b"rb.9.8.7.000000000001");
    }

    #[test]
    fn striped_sparse_discard_classifies_aggregate_object_coverage() {
        let mib = 1024 * 1024;
        let header = ImageHeader {
            order: 20,
            size: 4 * mib * 2,
            features: (1 << 1) | 1,
            incompatible_features: (1 << 1) | 1,
            object_prefix: b"rbd_data.rollback".to_vec(),
            data_pool_id: -1,
        };
        let layout = ImageLayout::from_header_with_stripe(
            &header,
            Some(StripeGeometry {
                unit: 64 * 1024,
                count: 2,
            }),
        )
        .unwrap();
        let plan = plan_sparse_mutations(&layout, 0, 2 * mib, None, 65536).unwrap();
        assert_eq!(plan.len(), 2);
        assert!(plan.iter().all(|(_, offset, length, action)| {
            *offset == 0 && *length == mib && matches!(action, SparseMutation::Remove)
        }));
    }

    #[test]
    fn sparse_full_striped_set_removes_each_physical_object_once() {
        let mib = 1024 * 1024;
        for count in [1, 2, 3] {
            let layout = striped_layout(8 * mib * count, count);
            let plan = plan_sparse_mutations(&layout, 0, 4 * mib * count, None, 65536).unwrap();
            assert_eq!(plan.len(), count as usize);
            let mut numbers = Vec::new();
            for (number, offset, length, action) in plan {
                numbers.push(number);
                assert_eq!((offset, length), (0, 4 * mib));
                assert!(matches!(action, SparseMutation::Remove));
            }
            numbers.sort_unstable();
            assert_eq!(numbers, (0..count).collect::<Vec<_>>());
            let thick = plan_sparse_mutations(&layout, 0, 4 * mib * count, Some(true), 0).unwrap();
            assert!(
                thick
                    .iter()
                    .all(|(_, _, _, action)| matches!(action, SparseMutation::ThickZero))
            );
        }
    }

    #[test]
    fn sparse_physical_ranges_cover_exactly_the_logical_query() {
        let mib = 1024 * 1024;
        for count in [1, 2, 3] {
            let layout = striped_layout(13 * mib + 123, count);
            for (start, length) in [
                (0, 123),
                (mib - 17, 3 * mib + 41),
                (5 * mib + 33, 8 * mib + 900),
            ] {
                let plan = plan_sparse_mutations(&layout, start, length, Some(false), 0).unwrap();
                let mut numbers = std::collections::BTreeSet::new();
                let mut covered = Vec::new();
                for (number, offset, length, _) in plan {
                    assert!(
                        numbers.insert(number),
                        "one compound mutation per physical object"
                    );
                    let mut cursor = offset;
                    while cursor < offset + length {
                        let (logical, span) = layout
                            .object_span(number, cursor, offset + length - cursor)
                            .unwrap();
                        covered.push((logical, logical + span));
                        cursor += span;
                    }
                }
                covered.sort_unstable();
                let mut cursor = start;
                for (begin, end) in covered {
                    assert_eq!(begin, cursor);
                    cursor = end;
                }
                assert_eq!(cursor, (start + length).min(layout.image_size()));
            }
        }
    }

    #[test]
    fn sparse_combines_stripes_before_granularity_and_tail_classification() {
        let mib = 1024 * 1024;
        let layout = striped_layout(8 * mib, 2);
        let plan = plan_sparse_mutations(&layout, mib, 7 * mib, None, 2 * mib).unwrap();
        assert_eq!(plan.len(), 2);
        for (number, offset, length, action) in plan {
            if number == 1 {
                assert_eq!((offset, length), (0, 4 * mib));
                assert!(matches!(action, SparseMutation::Remove));
            } else {
                assert_eq!((number, offset, length), (0, 2 * mib, 2 * mib));
                assert!(matches!(action, SparseMutation::Truncate));
            }
        }
    }

    #[test]
    fn a_discard_rounds_the_start_up_and_the_end_down() {
        assert_eq!(
            align_discard(100, 200_000, 4 * 1024 * 1024, DEFAULT_DISCARD_GRANULARITY),
            Some((65_536, 131_072))
        );
        assert_eq!(
            align_discard(65_536, 65_536, 4 * 1024 * 1024, DEFAULT_DISCARD_GRANULARITY),
            Some((65_536, 65_536))
        );
    }

    #[test]
    fn an_unaligned_discard_below_the_granularity_is_skipped() {
        assert_eq!(
            align_discard(128, 512, 4096, DEFAULT_DISCARD_GRANULARITY),
            None
        );
        assert_eq!(
            align_discard(0, 64 * 1024, 4 * 1024 * 1024, DEFAULT_DISCARD_GRANULARITY),
            Some((0, 64 * 1024))
        );
    }

    #[test]
    fn a_tail_discard_keeps_its_range_when_the_granularity_is_not_smaller() {
        // The granularity is not smaller than the object and the range reaches
        // the object end: a tail truncation frees space at any size.
        assert_eq!(
            align_discard(2048, 2048, 4096, DEFAULT_DISCARD_GRANULARITY),
            Some((2048, 2048))
        );
        // A range that does not reach the object end is still aligned.
        assert_eq!(
            align_discard(2048, 1024, 4096, DEFAULT_DISCARD_GRANULARITY),
            None
        );
    }

    #[test]
    fn encrypted_compare_reads_absent_and_short_units_as_plaintext_zeroes() {
        let cryptor = rustyrbd::luks::Cryptor::new(&[7; 32], 4096, 512).unwrap();
        // Never-written sectors compare as plaintext zeroes, not as the
        // decryption of zero ciphertext.
        let mut buffer = vec![0xa5u8; 1024];
        encrypted_unit_plaintext(&cryptor, &mut buffer, None, 8192).unwrap();
        assert!(buffer.iter().all(|byte| *byte == 0));
        assert_eq!(first_mismatch(&buffer[3..19], &[0u8; 16]), None);
        // A short reply decrypts its returned unit; the rest is zero.
        let plain: Vec<u8> = (0..1024).map(|index| index as u8).collect();
        let mut stored = plain.clone();
        cryptor.encrypt(&mut stored, 8192).unwrap();
        let mut buffer = stored.clone();
        encrypted_unit_plaintext(&cryptor, &mut buffer, Some(512), 8192).unwrap();
        assert_eq!(&buffer[..512], &plain[..512]);
        assert!(buffer[512..].iter().all(|byte| *byte == 0));
        // A reply that ends inside a crypto unit is not decryptable.
        let mut buffer = stored;
        assert_eq!(
            encrypted_unit_plaintext(&cryptor, &mut buffer, Some(100), 8192),
            Err(-libc::EIO)
        );
    }

    #[test]
    fn encrypted_compare_decrypts_object_fragment_inside_larger_xts_unit() {
        let cryptor = rustyrbd::luks::Cryptor::new(&[7; 32], 4096, 4096).unwrap();
        let plain: Vec<u8> = (0..4096).map(|index| (index % 251) as u8).collect();
        let mut stored = plain.clone();
        cryptor.encrypt(&mut stored, 8192).unwrap();
        let mut fragment = stored[512..1024].to_vec();
        encrypted_unit_plaintext(&cryptor, &mut fragment, Some(512), 8192 + 512).unwrap();
        assert_eq!(fragment, plain[512..1024]);
        fragment.fill(0xa5);
        encrypted_unit_plaintext(&cryptor, &mut fragment, None, 8192 + 512).unwrap();
        assert!(fragment.iter().all(|byte| *byte == 0));
    }

    #[test]
    fn encrypted_generated_chunks_stay_within_one_object_extent() {
        let object = 4u64 << 20;
        // A whole-image thick zero stages at most one object extent.
        assert_eq!(
            encrypted_chunk_len(0, object, 1 << 40, 4096),
            Ok(object as usize)
        );
        // A LUKS data offset that is not object aligned still yields
        // crypto-unit aligned chunks ending at the object boundary.
        assert_eq!(
            encrypted_chunk_len(4096, object - 8192, 1 << 40, 4096),
            Ok((object - 8192) as usize)
        );
        // The request end clips the final chunk.
        assert_eq!(encrypted_chunk_len(8192, object, 12288, 4096), Ok(4096));
        // An extent shorter than one crypto unit rounds up to the unit.
        assert_eq!(encrypted_chunk_len(0, 512, 1 << 20, 4096), Ok(4096));
    }

    #[test]
    fn pattern_fill_keeps_the_logical_phase_across_chunks() {
        let pattern = b"ABCDE";
        let mut whole = vec![0u8; 23];
        fill_pattern(&mut whole, pattern, 0);
        let mut chunked = Vec::new();
        for (start, end) in [(0usize, 7usize), (7, 16), (16, 23)] {
            let mut chunk = vec![0u8; end - start];
            fill_pattern(&mut chunk, pattern, start % pattern.len());
            chunked.extend_from_slice(&chunk);
        }
        assert_eq!(chunked, whole);
        assert_eq!(&whole[..7], b"ABCDEAB");
    }

    #[test]
    fn encrypted_compare_copies_up_once_when_the_parent_range_has_no_data() {
        // First absent read of an inheriting clone object: copy up.
        assert!(copyup_wanted(true, true, false));
        // The copy-up materialized nothing (object still absent): no second
        // attempt, the exclusive-create path proceeds instead of spinning.
        assert!(!copyup_wanted(true, true, true));
        // Present or non-inheriting objects never copy up.
        assert!(!copyup_wanted(false, true, false));
        assert!(!copyup_wanted(true, false, false));
    }

    #[test]
    fn encrypted_compare_mismatch_is_the_index_within_the_compare_buffer() {
        // The published offset carries no object base or LUKS data offset,
        // so a payload request near the start of the image cannot underflow.
        assert_eq!(first_mismatch(&[1, 2, 3, 4], &[1, 2, 9, 4]), Some(2));
        assert_eq!(first_mismatch(&[0; 8], &[0; 8]), None);
        assert_eq!(first_mismatch(&[5], &[6]), Some(0));
    }

    #[test]
    fn writer_capability_follows_feature_transitions_without_refusal() {
        // Every pinned ordinary {E, O, F} base mask is an admitted writer
        // capability: open-writer transitions reconfigure instead of
        // refusing (the refresh action is tested separately).
        for mask in [0u64, 1, 4, 5, 12, 13, 28, 29, 61] {
            assert!(WriterCapabilities::from_features(mask).is_ok());
        }
        // The {E,O,F} dependencies are create/update rules: a stored image
        // with OBJECT_MAP and no lock, or FAST_DIFF and no map, opens.
        for admitted in [8u64, 16, 8 | 16] {
            let capabilities = WriterCapabilities::from_features(admitted).unwrap();
            assert!(!capabilities.exclusive_lock);
            assert_eq!(capabilities.object_map, admitted & FEATURE_OBJECT_MAP != 0);
            assert_eq!(capabilities.fast_diff, admitted & FEATURE_FAST_DIFF != 0);
        }
    }

    /// The writable-open mask of the pinned feature set, one row per bit
    /// (writer-feature-admission.md "Writable open feature mask").
    #[test]
    fn writable_open_admits_every_pinned_feature_bit() {
        // The persistent-cache state bit the (absent) plugin library owns
        // (plugin-lifecycle.md "Stock without the plugin library").
        const DIRTY_CACHE: u64 = 1 << 11;
        // Bits that need no writer capability are admitted independently.
        for bit in [
            FEATURE_LAYERING,
            FEATURE_STRIPINGV2,
            FEATURE_DEEP_FLATTEN,
            FEATURE_DATA_POOL,
            FEATURE_OPERATIONS,
            FEATURE_NON_PRIMARY,
            DIRTY_CACHE,
        ] {
            let capabilities = WriterCapabilities::from_features(bit).unwrap();
            assert_eq!(capabilities, WriterCapabilities::from_features(0).unwrap());
        }
        // The four capability bits map to exactly one capability each.
        let lock = WriterCapabilities::from_features(FEATURE_EXCLUSIVE_LOCK).unwrap();
        assert!(lock.exclusive_lock && !lock.object_map && !lock.fast_diff && !lock.journaling);
        let map =
            WriterCapabilities::from_features(FEATURE_EXCLUSIVE_LOCK | FEATURE_OBJECT_MAP).unwrap();
        assert!(map.exclusive_lock && map.object_map && !map.fast_diff);
        let diff = WriterCapabilities::from_features(
            FEATURE_EXCLUSIVE_LOCK | FEATURE_OBJECT_MAP | FEATURE_FAST_DIFF,
        )
        .unwrap();
        assert!(diff.exclusive_lock && diff.object_map && diff.fast_diff);
        // MIGRATING is a header state: stock's writable refresh refuses it
        // with -EROFS, and the refusal carries that cause.
        assert_eq!(
            WriterCapabilities::from_features(FEATURE_MIGRATING),
            Err(OpenRefusal::MigratingHeader)
        );
        assert_eq!(
            WriterCapabilities::from_features(61 | FEATURE_MIGRATING),
            Err(OpenRefusal::MigratingHeader)
        );
        // JOURNALING without the lock is not a stock-created state and never
        // runs unjournaled.
        assert_eq!(
            WriterCapabilities::from_features(FEATURE_JOURNALING),
            Err(OpenRefusal::JournalingWithoutLock)
        );
        // Bits outside FEATURES_ALL are masked exactly as the class masks the
        // writable reply: they are not capabilities and do not refuse.
        for unknown in [1u64 << 12, 1 << 63, FEATURES_ALL | 1 << 12] {
            assert_eq!(
                WriterCapabilities::from_features(unknown),
                WriterCapabilities::from_features(unknown & FEATURES_ALL)
            );
        }
        // Every known bit except the migration state is one capability word;
        // the full pinned mask itself is a migrating header and is refused.
        let all = WriterCapabilities::from_features(FEATURES_ALL & !FEATURE_MIGRATING).unwrap();
        assert!(all.exclusive_lock && all.object_map && all.fast_diff && all.journaling);
        assert_eq!(
            WriterCapabilities::from_features(FEATURES_ALL),
            Err(OpenRefusal::MigratingHeader)
        );
    }

    /// A writable open of a migrating header answers stock's `-EROFS` and
    /// reports the cause, which is what the snapshot-selected read-only
    /// fallback of the public open keys on (`image_api/write.rs`), not the
    /// errno, because the same open path answers `-EROFS` for other causes too (writer-feature-admission.md "Writable open feature mask",
    /// live row `migrating-source`).
    #[test]
    fn migrating_header_refusal_is_stock_erofs_with_the_migrating_cause() {
        for mask in [
            FEATURE_MIGRATING,
            FEATURE_EXCLUSIVE_LOCK | FEATURE_MIGRATING,
            FEATURE_LAYERING | FEATURE_MIGRATING,
            FEATURE_MIGRATING | FEATURE_NON_PRIMARY,
            FEATURES_ALL,
        ] {
            let refusal = WriterCapabilities::from_features(mask).unwrap_err();
            assert_eq!(refusal, OpenRefusal::MigratingHeader, "mask {mask:#x}");
            assert_eq!(refusal.errno(), -libc::EROFS, "mask {mask:#x}");
            assert!(refusal.serves_snapshot_read(), "mask {mask:#x}");
        }
    }

    /// Every other refusal of the same open path keeps its own errno and is
    /// not served through the snapshot read-only view: the `-EROFS` of a
    /// PREPARING migration destination (`WritePurpose::validate`), and the
    /// `-EOPNOTSUPP` of JOURNALING without EXCLUSIVE_LOCK and of an unknown
    /// header flag (`head_layout`).
    #[test]
    fn non_migrating_refusals_keep_their_errno() {
        let journaling = WriterCapabilities::from_features(FEATURE_JOURNALING).unwrap_err();
        assert_eq!(journaling, OpenRefusal::JournalingWithoutLock);
        assert_eq!(journaling.errno(), -libc::EOPNOTSUPP);
        assert!(journaling.serves_snapshot_read());
        let preparing = OpenRefusal::from(-libc::EROFS);
        assert_eq!(preparing, OpenRefusal::Refused(-libc::EROFS));
        assert_eq!(preparing.errno(), -libc::EROFS);
        assert!(!preparing.serves_snapshot_read());
        let unknown_flag = OpenRefusal::Refused(-libc::EOPNOTSUPP);
        assert_eq!(unknown_flag.errno(), -libc::EOPNOTSUPP);
        assert!(unknown_flag.serves_snapshot_read());
        // The NON_PRIMARY read-only handle is not refused at open: the
        // capability word already clears the lock and the DATA gate answers
        // -EROFS (writer_state, "non-primary" live row).
        let (capabilities, read_only) =
            writer_state(WritePurpose::Image, FEATURE_NON_PRIMARY, false).unwrap();
        assert!(read_only && !capabilities.exclusive_lock);
    }

    #[test]
    fn journaling_without_an_open_session_refuses_data_admission() {
        // A JOURNALING image whose session is closed (no owner, failed open)
        // must never admit an unjournaled DATA request.
        assert_eq!(journal_admission(false, false), Err(-libc::EROFS));
        // During replay the re-executed DATA is unjournaled.
        assert_eq!(journal_admission(false, true), Ok(false));
        // An open session journals.
        assert_eq!(journal_admission(true, false), Ok(true));
    }

    #[test]
    fn journaling_is_accepted_only_with_the_exclusive_lock() {
        let accepted =
            WriterCapabilities::from_features(FEATURE_EXCLUSIVE_LOCK | FEATURE_JOURNALING).unwrap();
        assert!(accepted.journaling);
        assert!(accepted.exclusive_lock);
        assert_eq!(
            WriterCapabilities::from_features(FEATURE_JOURNALING),
            Err(OpenRefusal::JournalingWithoutLock)
        );
    }

    #[test]
    fn journaling_header_is_read_only_geometry_compatible() {
        // Read-only and snapshot opens build the layout directly and never run
        // the writable capability gate.
        let header = ImageHeader {
            order: 22,
            size: 1 << 20,
            features: FEATURE_EXCLUSIVE_LOCK | FEATURE_JOURNALING,
            incompatible_features: 0,
            object_prefix: b"rbd_data.journaling".to_vec(),
            data_pool_id: -1,
        };
        assert!(ImageLayout::from_header_with_stripe(&header, None).is_ok());
    }

    #[test]
    fn data_pool_routing_does_not_require_lock_or_map_capabilities() {
        for mask in [0, 1, 4, 12, 28, 61] {
            assert_eq!(
                WriterCapabilities::from_features(mask | FEATURE_DATA_POOL),
                WriterCapabilities::from_features(mask)
            );
        }
        // DATA_POOL is independent of the capability bits, including a stored
        // map without a lock and a migrating header.
        for mask in [8u64, 16, 1 << 63] {
            assert_eq!(
                WriterCapabilities::from_features(mask | FEATURE_DATA_POOL),
                WriterCapabilities::from_features(mask)
            );
        }
        assert_eq!(
            WriterCapabilities::from_features(FEATURE_DATA_POOL | FEATURE_MIGRATING),
            Err(OpenRefusal::MigratingHeader)
        );
    }

    #[test]
    fn striped_geometry_is_an_independent_writer_capability() {
        // STRIPINGV2 records the image's object mapping. Ordinary writes,
        // snapshots, and rollback use the captured ImageLayout to address it.
        // Object maps use the same physical object numbers and object count.
        for mask in [FEATURE_STRIPINGV2, FEATURE_LAYERING | FEATURE_STRIPINGV2] {
            assert!(WriterCapabilities::from_features(mask).is_ok());
            assert_eq!(
                WriterCapabilities::from_features(mask | FEATURE_DATA_POOL),
                WriterCapabilities::from_features(mask)
            );
        }
        // An unknown bit is outside the class's writable mask and stays
        // ignored; it never makes a capability out of STRIPINGV2.
        assert_eq!(
            WriterCapabilities::from_features(FEATURE_STRIPINGV2 | (1 << 63)),
            WriterCapabilities::from_features(FEATURE_STRIPINGV2)
        );
    }

    #[test]
    fn sparsify_accepts_only_pinned_chunk_sizes() {
        assert_eq!(validate_sparse_size(4096, 4096), 0);
        assert_eq!(validate_sparse_size(1 << 20, 1 << 20), 0);
        assert_eq!(validate_sparse_size(0, 4096), -libc::EINVAL);
        assert_eq!(validate_sparse_size(2048, 4096), -libc::EINVAL);
        assert_eq!(validate_sparse_size(6144, 1 << 20), -libc::EINVAL);
        assert_eq!(validate_sparse_size(1 << 20, 4096), -libc::EINVAL);
    }
    #[test]
    fn header_contention_and_post_acquire_errors_have_distinct_control_flow() {
        for status in [-libc::EBUSY, -libc::EAGAIN] {
            assert!(OwnerAcquireError::Header(status).waits_for_peer());
            assert!(!OwnerAcquireError::Preparation(status).waits_for_peer());
            assert_eq!(OwnerAcquireError::Preparation(status).status(), status);
        }
        assert!(!OwnerAcquireError::Header(-libc::EEXIST).waits_for_peer());
        assert_eq!(OwnerAcquireError::Preparation(1).status(), -libc::EIO);
    }
    #[test]
    fn failed_preparation_retains_its_real_lease_until_explicit_cleanup_retry() {
        use std::{
            cell::{Cell, RefCell},
            collections::VecDeque,
            rc::Rc,
        };
        struct Lease {
            calls: Rc<Cell<usize>>,
            drops: Rc<Cell<usize>>,
            results: Rc<RefCell<VecDeque<i32>>>,
        }
        impl PreparationCleanup for Lease {
            fn cleanup(&mut self) -> i32 {
                self.calls.set(self.calls.get() + 1);
                self.results
                    .borrow_mut()
                    .pop_front()
                    .expect("unexpected cleanup attempt")
            }
        }
        impl Drop for Lease {
            fn drop(&mut self) {
                self.drops.set(self.drops.get() + 1);
            }
        }
        for cleanup_status in [-libc::EIO, -libc::ENOTCONN, 1] {
            let calls = Rc::new(Cell::new(0));
            let drops = Rc::new(Cell::new(0));
            let lease = Lease {
                calls: Rc::clone(&calls),
                drops: Rc::clone(&drops),
                results: Rc::new(RefCell::new([cleanup_status, 0].into())),
            };
            let (error, failed) = rollback_preparation(lease, -libc::EBADMSG);
            assert_eq!(error.status(), -libc::EBADMSG);
            assert_eq!(calls.get(), 1);
            assert_eq!(drops.get(), 0, "lease lost while cleanup remains uncertain");
            let mut failed = failed.expect("failed cleanup ownership missing");
            assert_eq!(
                failed.status,
                if cleanup_status < 0 {
                    cleanup_status
                } else {
                    -libc::EIO
                }
            );
            assert_eq!(failed.owner.cleanup(), 0);
            drop(failed);
            assert_eq!(calls.get(), 2);
            assert_eq!(drops.get(), 1);
        }
        let calls = Rc::new(Cell::new(0));
        let drops = Rc::new(Cell::new(0));
        let lease = Lease {
            calls: Rc::clone(&calls),
            drops: Rc::clone(&drops),
            results: Rc::new(RefCell::new([0].into())),
        };
        let (error, failed) = rollback_preparation(lease, -libc::EBUSY);
        assert_eq!(error.status(), -libc::EBUSY);
        assert!(failed.is_none());
        assert_eq!(calls.get(), 1);
        assert_eq!(drops.get(), 1);
    }
}
