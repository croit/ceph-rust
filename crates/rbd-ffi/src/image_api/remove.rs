// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Durable image removal through a retained metadata owner.

use crate::{
    metadata_lifecycle::MetadataLifecycle,
    rados_context::{LegacyHead, RadosContextPair, Watcher},
};
use rustyrados::diag;
use rustyrbd::migration_terminal::ImageRef;
use std::{
    ffi::{CStr, CString, c_char, c_int, c_void},
    ptr,
};

type Progress = Option<unsafe extern "C" fn(u64, u64, *mut c_void) -> c_int>;

const FEATURE_OBJECT_MAP: u64 = 1 << 3;
const KNOWN_OPERATION_FEATURES: u64 = 0x0f;
/// Clone v2 child: detach through the parent header's child set.
const OPERATION_FEATURE_CLONE_CHILD: u64 = 1 << 1;

fn validate_operation_features(features: Option<u64>) -> Result<(), c_int> {
    if features.unwrap_or(0) & !KNOWN_OPERATION_FEATURES != 0 {
        Err(-libc::EROFS)
    } else {
        Ok(())
    }
}

pub(super) fn validate_owned_head(
    lifecycle: &MetadataLifecycle,
    image_id: &[u8],
    own_client: rustyrbd::LockClientId,
) -> Result<u64, c_int> {
    validate_head(lifecycle, image_id, own_client, false)
}

fn validate_head(
    lifecycle: &MetadataLifecycle,
    image_id: &[u8],
    own_client: rustyrbd::LockClientId,
    preflight: bool,
) -> Result<u64, c_int> {
    lifecycle.with_head(|contexts, head, migration_active| {
        if migration_active {
            return Err(-libc::EBUSY);
        }
        validate_operation_features(head.op_features())?;
        let mut snapshot_contexts = contexts
            .duplicate_metadata_pair()
            .map_err(super::context_errno)?;
        for &snapshot_id in &head.snap_context().ids {
            let info = snapshot_contexts
                .observe_snapshot_info_allocated(image_id, snapshot_id)
                .map_err(super::read_errno)?
                .value;
            if !preflight || classify_pre_remove(&info.namespace) == PreRemoveSnapshot::Refuse {
                return Err(-libc::ENOTEMPTY);
            }
        }
        let features = head.header().features;
        if has_foreign_watchers(contexts, image_id, Some(own_client))? {
            return Err(-libc::EBUSY);
        }
        if head.group().is_some() {
            return Err(-libc::EMLINK);
        }
        Ok(features)
    })?
}

/// Header watchers of an image ID other than `own_client` and the rbd-mirror
/// daemon. ID adapter over [`has_foreign_object_watchers`].
pub(crate) fn has_foreign_watchers(
    contexts: &RadosContextPair,
    image_id: &[u8],
    own_client: Option<rustyrbd::LockClientId>,
) -> Result<bool, c_int> {
    let object =
        CString::new(ImageRef::by_id(image_id).header_object_name()).map_err(|_| -libc::EINVAL)?;
    has_foreign_object_watchers(contexts, &object, own_client)
}

/// Header-object watchers other than `own_client` and the rbd-mirror daemon.
///
/// This is the one foreign-watcher rule for removal and migration.
/// `own_client` is `Some` for a format-2 writable owner (its own watch is
/// identified by instance and cookie) and `None` for an endpoint that
/// registers no watch of its own (format 1, and the read-only migration
/// observation). A failed `rbd_mirroring` watcher query cannot prove that an
/// address belongs to mirroring, so it keeps every header watcher
/// significant; `-ENOENT` is the normal empty case and every other error is
/// logged (loud timeouts) instead of being swallowed.
pub(crate) fn has_foreign_object_watchers(
    contexts: &RadosContextPair,
    object: &CStr,
    own_client: Option<rustyrbd::LockClientId>,
) -> Result<bool, c_int> {
    let watchers = contexts.list_object_watchers(object)?;
    let own = own_client.map_or(OwnWatch::Nothing, OwnWatch::Client);
    Ok(foreign_watchers(
        &watchers,
        &mirror_watcher_addresses(contexts),
        own,
    ))
}

/// Which header watchers belong to this client and never block a removal.
#[derive(Clone, Copy)]
enum OwnWatch {
    /// No watcher belongs to this client: every non-mirror watcher is foreign.
    /// A format-1 removal registers no watch of its own, so this is its case.
    Nothing,
    /// This client's own watch, identified by instance and cookie (format 2).
    Client(rustyrbd::LockClientId),
}

impl OwnWatch {
    fn matches(self, watcher: &Watcher) -> bool {
        match self {
            Self::Nothing => false,
            Self::Client(client) => watcher_is_client(watcher.id, watcher.cookie, client),
        }
    }
}

/// Any watcher that is neither this client's nor the rbd-mirror daemon's.
fn foreign_watchers(watchers: &[Watcher], mirror_addresses: &[Vec<u8>], own: OwnWatch) -> bool {
    watchers
        .iter()
        .any(|watcher| !own.matches(watcher) && !mirror_addresses.contains(&watcher.address))
}

/// Addresses of the rbd-mirror daemon's watchers. A failed mirror-object
/// watcher query cannot prove that an address belongs to mirroring, so it
/// keeps every such header watcher significant. `-ENOENT` is the normal empty
/// case; any other error is logged and treated the same way.
fn mirror_watcher_addresses(contexts: &RadosContextPair) -> Vec<Vec<u8>> {
    match contexts.list_object_watchers(c"rbd_mirroring") {
        Ok(watchers) => watchers
            .into_iter()
            .map(|watcher| watcher.address)
            .collect(),
        Err(status) => {
            if status != -libc::ENOENT {
                diag!("WARNING RBD rbd_mirroring watcher query failed ({status})");
            }
            Vec::new()
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum PreRemoveSnapshot {
    /// Retired automatically before removal (classic auto-delete set).
    Prune,
    /// Belongs to mirror disable; neither pruned nor refused here.
    Ignore,
    /// Any other namespace makes the image non-empty.
    Refuse,
}

fn classify_pre_remove(namespace: &rustyrbd::SnapshotNamespace) -> PreRemoveSnapshot {
    match namespace {
        rustyrbd::SnapshotNamespace::Trash { .. } => PreRemoveSnapshot::Prune,
        rustyrbd::SnapshotNamespace::Mirror { .. } => PreRemoveSnapshot::Ignore,
        _ => PreRemoveSnapshot::Refuse,
    }
}

/// A TRASH snapshot still referenced by clones (EBUSY) is skipped and makes
/// the removal ECHILD after the remaining ones were tried; any other
/// failure stops pre-removal with its status.
fn pre_remove_outcome(statuses: &[c_int]) -> Result<(), c_int> {
    let mut busy = false;
    for &status in statuses {
        if status == -libc::EBUSY {
            busy = true;
        } else if status != 0 && status != -libc::ENOENT {
            return Err(status);
        }
    }
    if busy { Err(-libc::ECHILD) } else { Ok(()) }
}

fn watcher_is_client(id: i64, cookie: u64, client: rustyrbd::LockClientId) -> bool {
    // `rbd_watchers_list` exposes the entity numeric ID and exact cookie;
    // compare them with the watch's instance ID/cookie as a pair.
    u64::try_from(id).ok() == Some(client.instance) && cookie == client.watch_cookie
}

fn prune_owned_trash_snapshots(image: &MetadataLifecycle, image_id: &[u8]) -> Result<(), c_int> {
    let snapshots = image.with_head(|contexts, head, _| {
        let mut contexts = contexts
            .duplicate_metadata_pair()
            .map_err(super::context_errno)?;
        let mut targets = Vec::new();
        for &id in &head.snap_context().ids {
            let info = contexts
                .observe_snapshot_info_allocated(image_id, id)
                .map_err(super::read_errno)?
                .value;
            if classify_pre_remove(&info.namespace) == PreRemoveSnapshot::Prune {
                targets.push((info.namespace, info.name));
            }
        }
        Ok::<_, c_int>(targets)
    })??;
    let mut statuses = Vec::new();
    for (namespace, name) in snapshots {
        let status = image.remove_snapshot(&namespace, &name);
        statuses.push(status);
        if status != 0 && status != -libc::ENOENT && status != -libc::EBUSY {
            break;
        }
    }
    pre_remove_outcome(&statuses)
}

/// Public remove preflight closes before TrashMove opens its separate context.
fn preflight(contexts: &mut RadosContextPair, image_id: &[u8]) -> Result<(), c_int> {
    let temporary = contexts
        .duplicate_metadata_pair()
        .map_err(super::context_errno)?;
    let mut image = match MetadataLifecycle::open_removal(temporary, image_id) {
        Ok(image) => image,
        Err(status) if status == -libc::ENOENT => return Ok(()),
        Err(status) => return Err(status),
    };
    let result = image.prepare().and_then(|()| {
        validate_head(&image, image_id, image.watch_client_id()?, true)?;
        prune_owned_trash_snapshots(&image, image_id)
    });
    let closed = image.close();
    if closed != 0 {
        diag!("WARNING RBD removal preflight close failed ({closed})");
    }
    result
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RemovalPlan {
    source: u8,
    delay: u64,
    retain: bool,
}

fn removal_plan(
    move_to_trash: bool,
    delay: u64,
    move_parent: bool,
    preflight: Result<(), c_int>,
) -> Result<RemovalPlan, c_int> {
    use super::trash_write::{
        TRASH_IMAGE_SOURCE_REMOVING, TRASH_IMAGE_SOURCE_USER, TRASH_IMAGE_SOURCE_USER_PARENT,
    };
    if move_to_trash {
        return Ok(RemovalPlan {
            source: TRASH_IMAGE_SOURCE_USER,
            delay,
            retain: true,
        });
    }
    match preflight {
        Ok(()) => Ok(RemovalPlan {
            source: TRASH_IMAGE_SOURCE_REMOVING,
            delay: 0,
            retain: false,
        }),
        Err(status) if status == -libc::ECHILD && move_parent => Ok(RemovalPlan {
            source: TRASH_IMAGE_SOURCE_USER_PARENT,
            delay: 0,
            retain: true,
        }),
        Err(status) if status == -libc::ECHILD => Err(-libc::ENOTEMPTY),
        Err(status) => Err(status),
    }
}

/// Remove owned DATA objects while a temporary lifecycle image retains the
/// actual lock, watcher and object-map authority. The source REMOVING trash
/// entry is the durable identity used by a later call after interruption.
pub(super) fn remove_owned_objects(
    contexts: &mut RadosContextPair,
    image_id: &[u8],
    callback: Progress,
    data: *mut c_void,
    force: bool,
) -> c_int {
    remove_owned_objects_impl(
        contexts,
        image_id,
        &mut |object, count| {
            callback.map_or(0, |callback| unsafe { callback(object, count, data) })
        },
        force,
        false,
    )
}

/// Administrative full removal of a migrating destination (abort B9, ADR 0705
/// S5): the lifecycle opens administratively, so an ABORTING/EXECUTED
/// destination's migration record is accepted and never loaded. The trim
/// forwards `(object_no, object_count)` through `progress`; the caller removes
/// the directory entry and ID object separately (B9 is not from-trash).
pub(super) fn remove_image_administrative(
    contexts: &mut RadosContextPair,
    image_id: &[u8],
    progress: &mut dyn FnMut(u64, u64) -> i32,
) -> c_int {
    remove_owned_objects_impl(contexts, image_id, progress, false, true)
}

fn remove_owned_objects_impl(
    contexts: &mut RadosContextPair,
    image_id: &[u8],
    progress: &mut dyn FnMut(u64, u64) -> i32,
    force: bool,
    administrative: bool,
) -> c_int {
    let owner_contexts = match contexts.duplicate_metadata_pair() {
        Ok(contexts) => contexts,
        Err(error) => return super::context_errno(error),
    };
    let mut lifecycle = match if administrative {
        MetadataLifecycle::open_administrative(owner_contexts, image_id)
    } else {
        MetadataLifecycle::open_removal(owner_contexts, image_id)
    } {
        Ok(lifecycle) => lifecycle,
        Err(status) => return status,
    };
    if let Err(status) = lifecycle.prepare() {
        close_after_error(lifecycle);
        return status;
    }
    let own_client = match lifecycle.watch_client_id() {
        Ok(client) => client,
        Err(status) => {
            close_after_error(lifecycle);
            return status;
        }
    };
    let features = match validate_head(&lifecycle, image_id, own_client, true) {
        Ok(features) => features,
        Err(status) => {
            close_after_error(lifecycle);
            return status;
        }
    };
    if let Err(status) = prune_owned_trash_snapshots(&lifecycle, image_id) {
        close_after_error(lifecycle);
        return if status == -libc::ECHILD {
            -libc::ENOTEMPTY
        } else {
            status
        };
    }
    let removed_data = lifecycle.remove_data_objects(&mut *progress);
    if let Err(status) = removed_data {
        close_after_error(lifecycle);
        return status;
    }
    // Detach only after trim, and before losing the child's durable parent
    // identity. Keep the header intact on failure so another call can resume.
    let upstream = lifecycle.with_head(|owner, head, _| removal_upstream(owner, head, image_id));
    let detached = upstream
        .and_then(|upstream| upstream)
        .and_then(|upstream| upstream.map_or(Ok(()), |upstream| upstream.detach(&mut Vec::new())));
    if let Err(status) = detached {
        close_after_error(lifecycle);
        return status;
    }
    let lifecycle = std::cell::RefCell::new(lifecycle);
    let disabled = super::mirror_image_enable::disable_for_removal_with_callbacks(
        contexts,
        image_id,
        force,
        !force,
        |namespace, name| lifecycle.borrow().remove_snapshot(namespace, name),
        |record| {
            let mut lifecycle = lifecycle.borrow_mut();
            let status =
                lifecycle.promote_mirror(contexts, image_id, &record.global_image_id, record.mode);
            if status != 0 {
                return status;
            }
            if record.mode == super::mirror_image_enable::MODE_SNAPSHOT {
                // Forced promotion can restore HEAD from a completed remote
                // snapshot. Retire those restored objects before the header.
                return lifecycle
                    .remove_data_objects(|_, _| 0)
                    .map_or_else(|status| status, |()| 0);
            }
            0
        },
    );
    let mut lifecycle = lifecycle.into_inner();
    if disabled != 0 && disabled != -libc::EOPNOTSUPP {
        close_after_error(lifecycle);
        return disabled;
    }
    let own_client = match lifecycle.watch_client_id() {
        Ok(client) => client,
        Err(status) => {
            close_after_error(lifecycle);
            return status;
        }
    };
    if let Err(status) = validate_owned_head(&lifecycle, image_id, own_client) {
        close_after_error(lifecycle);
        return status;
    }
    if let Err(status) = lifecycle.release_map_lease() {
        close_after_error(lifecycle);
        return status;
    }

    if let Err(status) = lifecycle.begin_header_retirement() {
        close_after_error(lifecycle);
        return status;
    }
    if let Err(status) = lifecycle.remove_owned_header() {
        close_after_error(lifecycle);
        return status;
    }
    if let Err(status) = lifecycle.mark_header_retired() {
        close_after_error(lifecycle);
        return status;
    }
    let cleanup_status =
        remove_auxiliary_objects(contexts, image_id, features & FEATURE_OBJECT_MAP != 0);
    let close = lifecycle.close();
    if cleanup_status != 0 {
        if close != 0 {
            diag!("WARNING RBD removal owner close failed ({close})");
        }
        cleanup_status
    } else {
        close
    }
}

fn removal_upstream(
    contexts: &RadosContextPair,
    head: &rustyrbd::HeadObservation,
    image_id: &[u8],
) -> Result<Option<crate::snapshot_remove::Upstream>, c_int> {
    let parent = if let Some(&oldest) = head.snap_context().ids.last() {
        let mut snapshots = contexts
            .duplicate_metadata_pair()
            .map_err(super::context_errno)?;
        let snapshot = snapshots
            .observe_snapshot_allocated(head, image_id, oldest)
            .map_err(super::snapshot_errno)?;
        if snapshot.parent_overlap().is_some() {
            head.parent()
        } else {
            None
        }
    } else {
        removal_parent(head)?.map(|(parent, _)| parent)
    };
    let Some(parent) = parent else {
        return Ok(None);
    };
    let clone_v2 = head.op_features().unwrap_or(0) & OPERATION_FEATURE_CLONE_CHILD != 0;
    let parent_contexts = if clone_v2 {
        match contexts.for_parent(parent) {
            Ok(contexts) => contexts,
            Err(error) => {
                let status = super::context_errno(error);
                return if status == -libc::ENOENT {
                    Ok(None)
                } else {
                    Err(status)
                };
            }
        }
    } else {
        contexts
            .duplicate_metadata_pair()
            .map_err(super::context_errno)?
    };
    let (pool, namespace) = contexts.metadata_location();
    Ok(Some(crate::snapshot_remove::Upstream {
        parent: parent.clone(),
        contexts: parent_contexts,
        clone_v2,
        child: rustyrbd::ChildImageSpec {
            pool,
            namespace: namespace.to_vec(),
            image_id: image_id.to_vec(),
        },
    }))
}

fn removal_parent(
    head: &rustyrbd::HeadObservation,
) -> Result<Option<(&rustyrbd::ParentSpec, bool)>, c_int> {
    if !head.snap_context().ids.is_empty() {
        return Err(-libc::ENOTEMPTY);
    }
    Ok(head
        .parent()
        .filter(|_| head.parent_overlap().is_some())
        .map(|parent| {
            (
                parent,
                head.op_features().unwrap_or(0) & OPERATION_FEATURE_CLONE_CHILD != 0,
            )
        }))
}

/// Also used when resuming after header deletion: journal identity survives
/// independently in journal.<id>, even though image features are now lost.
pub(super) fn remove_auxiliary_objects(
    contexts: &mut RadosContextPair,
    image_id: &[u8],
    remove_map: bool,
) -> c_int {
    let status = super::mirror_image_enable::remove_image_journal(contexts, image_id);
    if status != 0 {
        return status;
    }
    let map_status = if remove_map {
        let mut name = b"rbd_object_map.".to_vec();
        name.extend_from_slice(image_id);
        match CString::new(name) {
            Ok(map) => {
                let status = contexts.remove_image_object(&map, false);
                if status == -libc::ENOENT { 0 } else { status }
            }
            Err(_) => -libc::EINVAL,
        }
    } else {
        0
    };
    if map_status != 0 {
        return map_status;
    }
    super::mirror_image_enable::remove_mirror_registration(contexts, image_id)
}

/// Close the retained owner after a failed stage. Its status is secondary to
/// the stage's error but still worth a warning.
fn close_after_error(lifecycle: MetadataLifecycle) {
    let status = lifecycle.close();
    if status != 0 {
        diag!("WARNING RBD removal owner close failed ({status})");
    }
}

/// The trash entry state gate of the from-trash administrative removal: the
/// entry must not be in flight (MOVING) or in restore (RESTORING).
fn from_trash_state_gate(state: u8) -> Result<(), c_int> {
    if state == super::trash_write::STATE_MOVING {
        return Err(-super::trash_write::EUCLEAN);
    }
    if state != super::trash_write::STATE_NORMAL && state != super::trash_write::STATE_REMOVING {
        return Err(-libc::EBUSY);
    }
    Ok(())
}

/// Administrative removal of an image that is already in the pool trash
/// (commit K3, ADR 0705 S3/S7): the lifecycle opens administratively, so the
/// migration record is accepted and never loaded; the name's directory steps
/// and the `rbd_id.<name>` object are skipped, because the trash move (Q2)
/// already retired both and the name may resolve to the destination. The trash
/// entry itself stays (fenced as REMOVING) for commit K4
/// ([`super::trash_write::trash_entry_remove`]), so a crash between K3 and K4
/// is still resolvable by identity (ADR 0705 D7).
pub(super) fn remove_from_trash(
    contexts: &mut RadosContextPair,
    image_id: &[u8],
    progress: &mut dyn FnMut(u64, u64) -> i32,
) -> c_int {
    // A missing entry is the already-finished removal (K4 ran).
    let record = match super::trash_write::trash_get(contexts, image_id) {
        Ok(record) => record,
        Err(status) if status == -libc::ENOENT => return 0,
        Err(status) => return status,
    };
    if let Err(status) = from_trash_state_gate(record.state) {
        return status;
    }
    let status = super::trash_write::trash_state_set(
        contexts,
        image_id,
        super::trash_write::STATE_REMOVING,
        super::trash_write::STATE_NORMAL,
    );
    if status < 0 && status != -libc::EOPNOTSUPP {
        return status;
    }
    let header_name = match super::head_object_name(image_id) {
        Ok(name) => name,
        Err(_) => {
            super::trash_write::rollback_removing(contexts, image_id);
            return -libc::EINVAL;
        }
    };
    match contexts.metadata_object_exists(&header_name) {
        0 => {
            let status = remove_image_administrative(contexts, image_id, progress);
            if status < 0 {
                super::trash_write::rollback_removing(contexts, image_id);
                return status;
            }
        }
        status if status == -libc::ENOENT => {
            // A crash inside K3 left only the by-ID objects (D7).
            let status = remove_auxiliary_objects(contexts, image_id, true);
            if status != 0 {
                super::trash_write::rollback_removing(contexts, image_id);
                return status;
            }
        }
        status => {
            super::trash_write::rollback_removing(contexts, image_id);
            return status;
        }
    }
    0
}

/// The persistent steps of a direct format-1 removal: "Remove
/// (`rbd_remove`, `rbd_remove_with_progress`)" steps 4-8 of
/// doc/spec/rustyrbd/ffi-format1-image.md. [`LegacyRemoveTarget`] implements
/// it against the cluster; the tests use an in-memory provider.
trait LegacyRemoveIo {
    /// Step 4 input: the refreshed header and its old snapshot list.
    fn observe_legacy(&mut self) -> Result<LegacyHead, c_int>;
    /// Step 4: any header watcher that is not the rbd-mirror daemon. This
    /// call registers no watch of its own, so no watcher is ours.
    fn has_foreign_watcher(&self) -> Result<bool, c_int>;
    /// Step 5: remove one data object; an absent object is already success.
    fn remove_data_object(&mut self, object: &CStr) -> c_int;
    /// Step 7: remove the header object, keeping `-ENOENT` for an absent one.
    fn remove_header(&mut self) -> c_int;
    /// Step 8: TMAPUP `'r' name` on `rbd_directory`.
    fn remove_directory_entry(&mut self) -> c_int;
}

/// A format-1 image name in one image ioctx: `<name>.rbd` plus the legacy
/// directory entry, both in the image's pool and namespace.
struct LegacyRemoveTarget<'a> {
    contexts: &'a mut RadosContextPair,
    name: &'a [u8],
    header_object: CString,
    /// K3 of a migration commit removes a source whose header carries the
    /// migration marker; every other removal refuses it.
    allow_migrating: bool,
}

impl<'a> LegacyRemoveTarget<'a> {
    fn new(contexts: &'a mut RadosContextPair, name: &'a [u8]) -> Result<Self, c_int> {
        Self::with_admission(contexts, name, false)
    }

    fn with_admission(
        contexts: &'a mut RadosContextPair,
        name: &'a [u8],
        allow_migrating: bool,
    ) -> Result<Self, c_int> {
        let mut object = name.to_vec();
        object.extend_from_slice(b".rbd");
        let header_object = CString::new(object).map_err(|_| -libc::EINVAL)?;
        Ok(Self {
            contexts,
            name,
            header_object,
            allow_migrating,
        })
    }
}

impl LegacyRemoveIo for LegacyRemoveTarget<'_> {
    fn observe_legacy(&mut self) -> Result<LegacyHead, c_int> {
        let legacy = self
            .contexts
            .observe_legacy_head(self.name)
            .map_err(super::legacy_errno)?;
        // Only the abort revert may write a marker header.
        if !self.allow_migrating {
            legacy.writable_admission()?;
        }
        // The writable open of a format-1 image installs its SnapContext; the
        // data objects below are removed under the same context.
        self.contexts
            .select_removal_snap_context(legacy.head.snap_context())?;
        Ok(legacy)
    }

    fn has_foreign_watcher(&self) -> Result<bool, c_int> {
        // This call registers no watch of its own, so no header watcher is
        // ours - not even one of the same client instance (another handle of
        // the same application may own it) - and only rbd-mirror is exempt.
        let watchers = self.contexts.list_object_watchers(&self.header_object)?;
        Ok(foreign_watchers(
            &watchers,
            &mirror_watcher_addresses(self.contexts),
            OwnWatch::Nothing,
        ))
    }

    fn remove_data_object(&mut self, object: &CStr) -> c_int {
        self.contexts.remove_data_object(object)
    }

    fn remove_header(&mut self) -> c_int {
        self.contexts.remove_pool_object_raw(&self.header_object)
    }

    fn remove_directory_entry(&mut self) -> c_int {
        match rustyrbd::encode_tmap_remove(self.name) {
            Ok(commands) => crate::rados_context::legacy_directory::LegacyDirectoryIo::tmap_update(
                self.contexts,
                &commands,
            ),
            Err(_) => -libc::EINVAL,
        }
    }
}

/// Steps 4-8 of a direct format-1 removal. Every step is one atomic object
/// op, so a failure leaves one of the addendum's listed partial states: a
/// trim failure keeps the header and the directory entry, a header-removal
/// failure leaves the directory entry behind for a rerun.
fn remove_legacy_image(
    io: &mut impl LegacyRemoveIo,
    progress: &mut dyn FnMut(u64, u64) -> i32,
) -> c_int {
    let legacy = match io.observe_legacy() {
        Ok(legacy) => legacy,
        // The header vanished between detection and this read: the name is a
        // directory-only leftover, the unknown-format branch of step 3.
        Err(status) if status == -libc::ENOENT => return remove_directory_only(io),
        Err(status) => return status,
    };
    // Step 4: every format-1 snapshot is a USER snapshot and blocks removal.
    if !legacy.snapshots.is_empty() {
        return -libc::ENOTEMPTY;
    }
    match io.has_foreign_watcher() {
        Ok(false) => {}
        Ok(true) => return -libc::EBUSY,
        Err(status) => return status,
    }
    // Step 5: trim every data object below the size. The progress callback
    // reports each logical slot, including the absent ones.
    let layout = match rustyrbd::ImageLayout::from_header_with_stripe(legacy.head.header(), None) {
        Ok(layout) => layout.with_legacy_object_names(),
        Err(_) => return -libc::EIO,
    };
    let mut object_name = Vec::new();
    let trimmed = crate::metadata_lifecycle::run_removal_slots(
        layout.object_count(),
        |number| {
            layout.write_object_name(number, &mut object_name);
            let object = CString::new(object_name.as_slice()).map_err(|_| -libc::EIO)?;
            let status = io.remove_data_object(&object);
            if status == 0 { Ok(()) } else { Err(status) }
        },
        progress,
    );
    if let Err(status) = trimmed {
        return status;
    }
    // Step 6 is a no-op here: no writable handle (and so no watch of our own)
    // was opened. Step 7 removes the header, step 8 the directory entry whose
    // result is the call result. Own deviation from the stock bug (adr/0256):
    // a header-removal error other than -ENOENT is returned, but step 8 still
    // runs so a header-less directory entry stays removable.
    let header = io.remove_header();
    let directory = io.remove_directory_entry();
    if header != 0 && header != -libc::ENOENT {
        return header;
    }
    directory
}

/// K3 of a format-1 migration source: the same direct removal steps 4-8 with
/// the caller's trim progress (spec "Format-1 source", "Commit K0-K5").
///
/// Reused by the migration store so the header-object error keeps the WP-5 S8
/// precedence (V1-3): a failed header removal is reported even though the
/// directory key removal still ran.
pub(super) fn remove_legacy_source(
    contexts: &mut RadosContextPair,
    name: &[u8],
    progress: &mut dyn FnMut(u64, u64) -> i32,
) -> Result<(), i32> {
    // K3 removes the migration source itself: its header carries the marker
    // (the writable admission of a user removal refuses that).
    let mut legacy = LegacyRemoveTarget::with_admission(contexts, name, true)?;
    match remove_legacy_image(&mut legacy, progress) {
        0 => Ok(()),
        status => Err(status),
    }
}

/// Step 3's unknown-format branch: a name without any image identity. Clearing
/// its directory entry is success; a failed TMAP update falls through to the
/// format-2 direct path, which ends `-ENOENT` for a name without an image.
fn remove_directory_only(io: &mut impl LegacyRemoveIo) -> c_int {
    let status = io.remove_directory_entry();
    if status == 0 {
        return 0;
    }
    if status != -libc::ENOENT {
        diag!("WARNING format1 remove directory cleanup failed ({status})");
    }
    -libc::ENOENT
}

unsafe fn remove(
    io: *mut c_void,
    name: *const c_char,
    callback: Progress,
    data: *mut c_void,
) -> c_int {
    if io.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    let name = unsafe { CStr::from_ptr(name) };
    if name.to_bytes().is_empty() {
        return -libc::EINVAL;
    }
    let mut contexts = match super::open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    // A missing directory identity is an interrupted REMOVING transition;
    // never reinterpret that durable record using newly changed options.
    let mut expected_id = None;
    let plan = match contexts.image_directory_id(name) {
        Ok(id) => {
            let (move_to_trash, delay, move_parent) = match contexts.removal_options() {
                Ok(options) => options,
                Err(status) => return status,
            };
            let validation = if move_to_trash {
                Ok(())
            } else {
                preflight(&mut contexts, &id)
            };
            expected_id = Some(id);
            match removal_plan(move_to_trash, delay, move_parent, validation) {
                Ok(plan) => plan,
                Err(status) => return status,
            }
        }
        Err(status) if status == -libc::ENOENT => RemovalPlan {
            source: super::trash_write::TRASH_IMAGE_SOURCE_REMOVING,
            delay: 0,
            retain: false,
        },
        Err(status) => return status,
    };
    let target = match super::trash_write::removal_move_checked(
        io,
        name,
        plan.delay,
        plan.source,
        expected_id.as_deref(),
    ) {
        Ok(target) => target,
        Err(status) => return status,
    };
    let mut progress = |object: u64, count: u64| {
        callback.map_or(0, |callback| unsafe { callback(object, count, data) })
    };
    // A name without a format-2 directory identity is either an interrupted
    // removal (resumed by ID above) or a format-1 image, which is removed
    // directly; only a name with no identity at all is the unknown-format
    // branch (ffi-format1-image.md, "Remove" steps 1-3).
    let id = match target {
        super::trash_write::RemovalMove::Trash(id) => id,
        super::trash_write::RemovalMove::LegacyImage => {
            let mut legacy = match LegacyRemoveTarget::new(&mut contexts, name.to_bytes()) {
                Ok(legacy) => legacy,
                Err(status) => return status,
            };
            return remove_legacy_image(&mut legacy, &mut progress);
        }
        super::trash_write::RemovalMove::Absent => {
            let mut legacy = match LegacyRemoveTarget::new(&mut contexts, name.to_bytes()) {
                Ok(legacy) => legacy,
                Err(status) => return status,
            };
            return remove_directory_only(&mut legacy);
        }
    };
    if plan.retain {
        return 0;
    }
    let id = match CString::new(id) {
        Ok(id) => id,
        Err(_) => return -libc::EINVAL,
    };
    let status = unsafe { super::trash_write::trash_remove(io, id.as_ptr(), true, callback, data) };
    if status != 0 {
        diag!("WARNING RBD removal object retirement failed ({status})");
    }
    if status == -libc::ENOTEMPTY || status == -libc::EBUSY || status == -libc::EMLINK {
        let restore = unsafe { super::trash_write::restore_removing(io, id.as_ptr()) };
        if restore != 0 {
            diag!("WARNING RBD refused removal restore failed ({restore}, image_id={id:?})");
        }
    }
    status
}

/// Retire an unpublished failed clone by immutable identity, including its
/// upstream registration. User trash-retention options do not apply to rollback.
pub(crate) fn remove_failed_clone(io: *mut c_void, name: &CStr, image_id: &[u8]) -> c_int {
    let mut contexts = match super::open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    if let Err(status) = preflight(&mut contexts, image_id) {
        return status;
    }
    let id = match super::trash_write::trash_move_checked(
        io,
        name,
        0,
        super::trash_write::TRASH_IMAGE_SOURCE_REMOVING,
        Some(image_id),
    ) {
        Ok(id) => id,
        Err(status) => return status,
    };
    let id = match CString::new(id) {
        Ok(id) => id,
        Err(_) => return -libc::EINVAL,
    };
    unsafe { super::trash_write::trash_remove(io, id.as_ptr(), true, None, ptr::null_mut()) }
}

/// Request removal of one head and its owned data objects.
/// # Safety
/// `io` is a live ioctx and `name` is NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_remove(io: *mut c_void, name: *const c_char) -> c_int {
    unsafe { remove(io, name, None, ptr::null_mut()) }
}

/// Remove one head with one progress callback per logical data-object slot.
/// # Safety
/// `io` and `name` follow `rbd_remove`. `data` remains valid for callbacks.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_remove_with_progress(
    io: *mut c_void,
    name: *const c_char,
    callback: Progress,
    data: *mut c_void,
) -> c_int {
    unsafe { remove(io, name, callback, data) }
}

#[cfg(test)]
mod tests {
    use super::{validate_operation_features, watcher_is_client};
    use crate::rados_context::legacy_directory::LegacyDirectoryIo;
    use crate::rados_context::legacy_directory::fake::FakeDirectory;
    use std::ffi::{CStr, c_int};

    #[test]
    fn removal_option_matrix_preserves_snapshots_and_child_retention_rules() {
        use super::{RemovalPlan, removal_plan};
        use crate::image_api::trash_write::{
            TRASH_IMAGE_SOURCE_REMOVING, TRASH_IMAGE_SOURCE_USER, TRASH_IMAGE_SOURCE_USER_PARENT,
        };
        for move_to_trash in [false, true] {
            for move_parent in [false, true] {
                for delay in [0, 3600] {
                    for status in [
                        Ok(()),
                        Err(-libc::ECHILD),
                        Err(-libc::ENOTEMPTY),
                        Err(-libc::EBUSY),
                        Err(-libc::EMLINK),
                        Err(-libc::EIO),
                    ] {
                        let actual = removal_plan(move_to_trash, delay, move_parent, status);
                        let expected = if move_to_trash {
                            Ok(RemovalPlan {
                                source: TRASH_IMAGE_SOURCE_USER,
                                delay,
                                retain: true,
                            })
                        } else if status == Err(-libc::ECHILD) && move_parent {
                            Ok(RemovalPlan {
                                source: TRASH_IMAGE_SOURCE_USER_PARENT,
                                delay: 0,
                                retain: true,
                            })
                        } else {
                            status
                                .map(|()| RemovalPlan {
                                    source: TRASH_IMAGE_SOURCE_REMOVING,
                                    delay: 0,
                                    retain: false,
                                })
                                .map_err(|error| {
                                    if error == -libc::ECHILD {
                                        -libc::ENOTEMPTY
                                    } else {
                                        error
                                    }
                                })
                        };
                        assert_eq!(
                            actual, expected,
                            "move={move_to_trash} parent={move_parent} delay={delay} status={status:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn pre_remove_prunes_trash_ignores_mirror_and_refuses_other_snapshots() {
        use super::{PreRemoveSnapshot, classify_pre_remove};
        use rustyrbd::SnapshotNamespace;
        assert_eq!(
            classify_pre_remove(&SnapshotNamespace::User),
            PreRemoveSnapshot::Refuse
        );
        assert_eq!(
            classify_pre_remove(&SnapshotNamespace::Trash {
                original_name: b"base".to_vec(),
                original_namespace_type: 0,
            }),
            PreRemoveSnapshot::Prune
        );
        assert_eq!(
            classify_pre_remove(&SnapshotNamespace::Mirror {
                state: 0,
                complete: true,
                peer_uuids: Vec::new(),
                primary_mirror_uuid: Vec::new(),
                primary_snap_id: 0,
                last_copied_object_number: 0,
                snap_seqs: Vec::new(),
            }),
            PreRemoveSnapshot::Ignore
        );
    }

    #[test]
    fn pre_remove_busy_trash_snapshot_is_echild_after_trying_the_rest() {
        use super::pre_remove_outcome;
        assert_eq!(pre_remove_outcome(&[]), Ok(()));
        assert_eq!(pre_remove_outcome(&[0, -libc::ENOENT]), Ok(()));
        assert_eq!(pre_remove_outcome(&[-libc::EBUSY, 0]), Err(-libc::ECHILD));
        assert_eq!(
            pre_remove_outcome(&[-libc::EBUSY, -libc::EIO]),
            Err(-libc::EIO)
        );
    }

    fn clone_head(
        v2: bool,
        overlap: Option<u64>,
        snapshots: Vec<u64>,
    ) -> rustyrbd::HeadObservation {
        use rustyrbd::{HeadInputs, ImageHeader, ImageSnapContext, ParentSpec, Versioned};
        rustyrbd::HeadObservation::assemble(HeadInputs {
            header: Versioned {
                value: ImageHeader {
                    order: 22,
                    size: 4096,
                    features: 1 | if v2 { 1 << 8 } else { 0 },
                    incompatible_features: 0,
                    object_prefix: b"rbd_data.child".to_vec(),
                    data_pool_id: -1,
                },
                user_version: 1,
            },
            snap_context: Versioned {
                value: ImageSnapContext {
                    sequence: 7,
                    ids: snapshots,
                },
                user_version: 1,
            },
            flags: Versioned {
                value: 0,
                user_version: 1,
            },
            parent: Versioned {
                value: Some(ParentSpec {
                    pool: 17,
                    namespace: b"parent-ns".to_vec(),
                    image_id: b"parent".to_vec(),
                    snapshot_id: 3,
                }),
                user_version: 1,
            },
            parent_overlap: Versioned {
                value: overlap,
                user_version: 1,
            },
            group: Versioned {
                value: None,
                user_version: 1,
            },
            stripe: None,
            op_features: v2.then_some(Versioned {
                value: 2,
                user_version: 1,
            }),
        })
        .unwrap()
    }

    #[test]
    fn image_removal_clone_versions_keep_exact_parent_and_zero_overlap() {
        for v2 in [false, true] {
            for overlap in [Some(0), Some(4096)] {
                let head = clone_head(v2, overlap, vec![]);
                let (parent, actual_v2) = super::removal_parent(&head).unwrap().unwrap();
                assert_eq!(actual_v2, v2);
                assert_eq!(parent.pool, 17);
                assert_eq!(parent.namespace, b"parent-ns");
                assert_eq!(parent.image_id, b"parent");
                assert_eq!(parent.snapshot_id, 3);
            }
            assert_eq!(
                super::removal_parent(&clone_head(v2, None, vec![])),
                Ok(None)
            );
        }
    }

    #[test]
    fn image_removal_clone_snapshots_block_before_detach() {
        for v2 in [false, true] {
            assert_eq!(
                super::removal_parent(&clone_head(v2, Some(0), vec![7])),
                Err(-libc::ENOTEMPTY)
            );
        }
    }

    #[test]
    fn unknown_operation_features_refuse_retirement_before_mutation() {
        assert_eq!(validate_operation_features(None), Ok(()));
        assert_eq!(validate_operation_features(Some(0x0f)), Ok(()));
        assert_eq!(validate_operation_features(Some(1 << 4)), Err(-libc::EROFS));
        assert_eq!(
            validate_operation_features(Some((1 << 4) | 1)),
            Err(-libc::EROFS)
        );
    }

    #[test]
    fn watcher_exclusion_matches_full_instance_and_cookie_identity() {
        let own = rustyrbd::LockClientId {
            instance: 17,
            watch_cookie: 23,
        };
        assert!(watcher_is_client(17, 23, own));
        // Cookies can collide across independent client instances.
        assert!(!watcher_is_client(18, 23, own));
        assert!(!watcher_is_client(17, 24, own));
        assert!(!watcher_is_client(-1, 23, own));
    }

    #[test]
    fn from_trash_removal_gates_the_trash_entry_state() {
        use super::from_trash_state_gate;
        use crate::image_api::trash_write::{EUCLEAN, STATE_MOVING, STATE_NORMAL, STATE_REMOVING};
        assert_eq!(from_trash_state_gate(STATE_NORMAL), Ok(()));
        assert_eq!(from_trash_state_gate(STATE_REMOVING), Ok(()));
        assert_eq!(from_trash_state_gate(STATE_MOVING), Err(-EUCLEAN));
        // RESTORING is the only remaining state; the entry is in flight.
        assert_eq!(from_trash_state_gate(3), Err(-libc::EBUSY));
    }

    /// In-memory direct format-1 removal provider: the `<name>.rbd` header and
    /// its old snapshot list, the data objects present in the pool, the header
    /// watchers and the `rbd_directory` TMAP semantics.
    struct FakeLegacyRemove {
        directory: FakeDirectory,
        name: Vec<u8>,
        head: Option<rustyrbd::HeadObservation>,
        snapshots: Vec<rustyrbd::SnapshotInfo>,
        objects: std::collections::BTreeSet<Vec<u8>>,
        watchers: Vec<super::Watcher>,
        mirror_addresses: Vec<Vec<u8>>,
        observe_status: Option<c_int>,
        header_status: Option<c_int>,
        data_failures: std::collections::BTreeMap<Vec<u8>, c_int>,
        removed: Vec<Vec<u8>>,
        events: Vec<&'static str>,
    }

    impl FakeLegacyRemove {
        /// A two-object image (order 22) with the given prefix and snapshots.
        fn new(prefix: &[u8], snap_ids: Vec<u64>) -> Self {
            let mut directory = FakeDirectory::default();
            assert_eq!(
                directory.tmap_update(&rustyrbd::encode_tmap_set(b"img").unwrap()),
                0
            );
            let mut objects = std::collections::BTreeSet::new();
            for number in 0..2u64 {
                objects.insert(format!("{}.{number:012x}", String::from_utf8_lossy(prefix)).into());
            }
            Self {
                directory,
                name: b"img".to_vec(),
                head: Some(legacy_head(prefix, snap_ids.clone())),
                snapshots: snap_ids
                    .into_iter()
                    .map(|id| rustyrbd::SnapshotInfo {
                        id,
                        namespace: rustyrbd::SnapshotNamespace::User,
                        name: format!("s{id}").into_bytes(),
                        image_size: 2 * OBJECT_SIZE,
                        timestamp_seconds: 0,
                        timestamp_nanoseconds: 0,
                        child_count: 0,
                    })
                    .collect(),
                objects,
                watchers: Vec::new(),
                mirror_addresses: Vec::new(),
                observe_status: None,
                header_status: None,
                data_failures: std::collections::BTreeMap::new(),
                removed: Vec::new(),
                events: Vec::new(),
            }
        }
    }

    const OBJECT_SIZE: u64 = 4 << 20;

    /// A featureless format-1 head: order 22, two objects, no parent, no group.
    fn legacy_head(prefix: &[u8], snap_ids: Vec<u64>) -> rustyrbd::HeadObservation {
        use rustyrbd::{HeadInputs, ImageHeader, ImageSnapContext, Versioned};
        let sequence = snap_ids.first().copied().unwrap_or(0);
        rustyrbd::HeadObservation::assemble(HeadInputs {
            header: Versioned {
                value: ImageHeader {
                    order: 22,
                    size: 2 * OBJECT_SIZE,
                    features: 0,
                    incompatible_features: 0,
                    object_prefix: prefix.to_vec(),
                    data_pool_id: -1,
                },
                user_version: 1,
            },
            snap_context: Versioned {
                value: ImageSnapContext {
                    sequence,
                    ids: snap_ids,
                },
                user_version: 1,
            },
            flags: Versioned {
                value: 0,
                user_version: 1,
            },
            parent: Versioned {
                value: None,
                user_version: 1,
            },
            parent_overlap: Versioned {
                value: None,
                user_version: 1,
            },
            group: Versioned {
                value: None,
                user_version: 1,
            },
            stripe: None,
            op_features: None,
        })
        .unwrap()
    }

    impl super::LegacyRemoveIo for FakeLegacyRemove {
        fn observe_legacy(&mut self) -> Result<crate::rados_context::LegacyHead, c_int> {
            self.events.push("observe");
            if let Some(status) = self.observe_status.take() {
                return Err(status);
            }
            match self.head.clone() {
                Some(head) => Ok(crate::rados_context::LegacyHead {
                    head,
                    snapshots: self.snapshots.clone(),
                    migrating: false,
                }),
                None => Err(-libc::ENOENT),
            }
        }

        fn has_foreign_watcher(&self) -> Result<bool, c_int> {
            Ok(super::foreign_watchers(
                &self.watchers,
                &self.mirror_addresses,
                super::OwnWatch::Nothing,
            ))
        }

        fn remove_data_object(&mut self, object: &CStr) -> c_int {
            let name = object.to_bytes().to_vec();
            if let Some(status) = self.data_failures.get(&name) {
                return *status;
            }
            if self.objects.remove(&name) {
                self.removed.push(name);
            }
            0
        }

        fn remove_header(&mut self) -> c_int {
            self.events.push("header");
            self.header_status.take().unwrap_or(0)
        }

        fn remove_directory_entry(&mut self) -> c_int {
            self.events.push("directory");
            crate::rados_context::legacy_directory::LegacyDirectoryIo::tmap_update(
                &mut self.directory,
                &rustyrbd::encode_tmap_remove(&self.name).unwrap(),
            )
        }
    }

    fn watcher(id: i64, cookie: u64, address: &[u8]) -> super::Watcher {
        super::Watcher {
            address: address.to_vec(),
            id,
            cookie,
        }
    }

    #[test]
    fn a_direct_removal_trims_data_then_header_then_the_directory_entry() {
        let mut io = FakeLegacyRemove::new(b"rb.1.2.3", Vec::new());
        let mut steps = Vec::new();
        let status = super::remove_legacy_image(&mut io, &mut |object, count| {
            steps.push((object, count));
            0
        });
        assert_eq!(status, 0);
        assert_eq!(
            io.removed,
            vec![
                b"rb.1.2.3.000000000000".to_vec(),
                b"rb.1.2.3.000000000001".to_vec(),
            ],
            "format-1 data objects carry 12 hex digits"
        );
        assert_eq!(io.events, ["observe", "header", "directory"]);
        assert!(io.directory.names().is_empty(), "directory entry removed");
        assert_eq!(steps, [(0, 2), (1, 2)]);
    }

    #[test]
    fn progress_reports_every_logical_slot_including_absent_objects() {
        let mut io = FakeLegacyRemove::new(b"rb.1.2.3", Vec::new());
        io.objects.remove(b"rb.1.2.3.000000000001".as_slice());
        let mut steps = Vec::new();
        assert_eq!(
            super::remove_legacy_image(&mut io, &mut |object, count| {
                steps.push((object, count));
                0
            }),
            0
        );
        assert_eq!(steps, [(0, 2), (1, 2)]);
        assert_eq!(io.removed, vec![b"rb.1.2.3.000000000000".to_vec()]);
    }

    #[test]
    fn snapshots_refuse_a_format1_removal_with_enotempty() {
        let mut io = FakeLegacyRemove::new(b"rb.1.2.3", vec![1]);
        assert_eq!(
            super::remove_legacy_image(&mut io, &mut |_, _| 0),
            -libc::ENOTEMPTY
        );
        assert_eq!(io.events, ["observe"]);
        assert_eq!(io.removed, Vec::<Vec<u8>>::new());
        assert_eq!(io.directory.names(), vec![b"img".to_vec()]);
    }

    #[test]
    fn a_foreign_watcher_refuses_a_format1_removal_with_ebusy() {
        let mut io = FakeLegacyRemove::new(b"rb.1.2.3", Vec::new());
        io.watchers.push(watcher(18, 23, b"192.0.2.1:6800/18"));
        assert_eq!(
            super::remove_legacy_image(&mut io, &mut |_, _| 0),
            -libc::EBUSY
        );
        assert_eq!(io.events, ["observe"]);
        assert_eq!(io.removed, Vec::<Vec<u8>>::new());
        assert_eq!(io.directory.names(), vec![b"img".to_vec()]);
    }

    #[test]
    fn a_watcher_of_our_own_client_instance_still_refuses_with_ebusy() {
        // The removal registers no watch of its own, so another handle of the
        // same application on the same image is a user of the image and
        // blocks it like any other watcher.
        let mut io = FakeLegacyRemove::new(b"rb.1.2.3", Vec::new());
        io.watchers.push(watcher(17, 23, b"192.0.2.1:6800/17"));
        assert_eq!(
            super::remove_legacy_image(&mut io, &mut |_, _| 0),
            -libc::EBUSY
        );
        assert_eq!(io.events, ["observe"]);
        assert_eq!(io.removed, Vec::<Vec<u8>>::new());
        assert_eq!(io.directory.names(), vec![b"img".to_vec()]);
    }

    #[test]
    fn a_mirror_watcher_does_not_block_a_removal() {
        let mut io = FakeLegacyRemove::new(b"rb.1.2.3", Vec::new());
        // The rbd-mirror daemon is identified by its watch address.
        io.mirror_addresses.push(b"192.0.2.2:6800/21".to_vec());
        io.watchers.push(watcher(21, 5, b"192.0.2.2:6800/21"));
        assert_eq!(super::remove_legacy_image(&mut io, &mut |_, _| 0), 0);
        assert_eq!(io.removed.len(), 2);
        assert!(io.directory.names().is_empty());
    }

    #[test]
    fn a_trim_failure_keeps_the_header_and_the_directory_entry() {
        let mut io = FakeLegacyRemove::new(b"rb.1.2.3", Vec::new());
        io.data_failures
            .insert(b"rb.1.2.3.000000000001".to_vec(), -libc::EIO);
        assert_eq!(
            super::remove_legacy_image(&mut io, &mut |_, _| 0),
            -libc::EIO
        );
        // The first object is gone, the header and the name are untouched.
        assert_eq!(io.removed, vec![b"rb.1.2.3.000000000000".to_vec()]);
        assert_eq!(io.events, ["observe"]);
        assert_eq!(io.directory.names(), vec![b"img".to_vec()]);
    }

    #[test]
    fn a_header_removal_error_is_reported_and_the_directory_entry_still_goes() {
        let mut io = FakeLegacyRemove::new(b"rb.1.2.3", Vec::new());
        io.header_status = Some(-libc::EIO);
        assert_eq!(
            super::remove_legacy_image(&mut io, &mut |_, _| 0),
            -libc::EIO
        );
        // Step 8 still ran: the header-less name is not left unremovable.
        assert_eq!(io.events, ["observe", "header", "directory"]);
        assert!(io.directory.names().is_empty());
    }

    #[test]
    fn an_absent_header_is_not_an_error_for_the_header_removal() {
        let mut io = FakeLegacyRemove::new(b"rb.1.2.3", Vec::new());
        io.header_status = Some(-libc::ENOENT);
        assert_eq!(super::remove_legacy_image(&mut io, &mut |_, _| 0), 0);
        assert!(io.directory.names().is_empty());
    }

    #[test]
    fn a_directory_only_leftover_is_cleared_by_a_rerun() {
        // Crash after the header removal: no `<name>.rbd`, but the name is
        // still in `rbd_directory`. The rerun takes the unknown-format branch.
        let mut io = FakeLegacyRemove::new(b"rb.1.2.3", Vec::new());
        io.head = None;
        assert_eq!(super::remove_legacy_image(&mut io, &mut |_, _| 0), 0);
        assert_eq!(io.events, ["observe", "directory"]);
        assert!(io.directory.names().is_empty());
        // An unknown name has no directory entry either: the TMAP RM answers
        // -ENOENT and the format-2 direct path ends -ENOENT.
        let mut absent = FakeLegacyRemove::new(b"rb.1.2.3", Vec::new());
        absent.head = None;
        absent.directory = FakeDirectory::default();
        assert_eq!(
            super::remove_legacy_image(&mut absent, &mut |_, _| 0),
            -libc::ENOENT
        );
    }
}
