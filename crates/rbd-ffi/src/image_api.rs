// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Experimental C image handle boundary for Ceph 21.2.0.

#[cfg(feature = "experimental-aio")]
mod aio_read;
#[cfg(feature = "librbd-cxx")]
pub use aio_read::Iovec;
#[cfg(feature = "experimental-aio")]
pub use aio_read::{rbd_aio_read, rbd_aio_read2, rbd_aio_readv};
#[cfg(feature = "experimental-write")]
pub(crate) mod lock_exclusive;
#[cfg(feature = "experimental-write")]
mod metadata;
#[cfg(feature = "experimental-write")]
pub use lock_exclusive::{
    rbd_break_lock, rbd_is_exclusive_lock_owner, rbd_lock_acquire, rbd_lock_break,
    rbd_lock_get_owners, rbd_lock_get_owners_cleanup, rbd_lock_release, rbd_update_features,
};
#[cfg(feature = "experimental-open")]
mod config;
#[cfg(feature = "experimental-write")]
pub(crate) use config::{
    local_config_bytes, local_config_value, parse_bool as parse_config_bool,
    parse_size as parse_config_size, parse_uint as parse_config_uint, validate_config_option_value,
};
#[cfg(feature = "experimental-write")]
mod admin;
#[cfg(all(feature = "experimental-write", test))]
mod admin_faults;
#[cfg(all(feature = "experimental-write", feature = "librbd-cxx"))]
mod check_object_map;
#[cfg(all(feature = "experimental-write", test))]
mod read_only_tests;
#[cfg(all(feature = "experimental-write", test))]
mod read_view_tests;
#[cfg(all(feature = "experimental-write", test))]
pub(crate) mod test_image;
#[cfg(all(feature = "experimental-write", feature = "librbd-cxx"))]
pub(crate) use check_object_map::check_object_map;
#[cfg(feature = "experimental-write")]
mod encryption;
#[cfg(feature = "experimental-write")]
pub(crate) use encryption::{probe_raw_header, publish_read_only_cryptor};
#[cfg(feature = "experimental-write")]
mod flatten;
#[cfg(feature = "experimental-write")]
mod rebuild_object_map;
#[cfg(feature = "experimental-write")]
mod remove;
#[cfg(feature = "experimental-write")]
pub(crate) use remove::remove_failed_clone;
#[cfg(feature = "experimental-write")]
pub(crate) use remove::{has_foreign_object_watchers, has_foreign_watchers};
#[cfg(feature = "experimental-write")]
mod rename;
#[cfg(feature = "experimental-write")]
mod snap_limit;
#[cfg(feature = "experimental-write")]
mod snap_mutate;
#[cfg(feature = "experimental-write")]
mod sparsify;
#[cfg(feature = "librbd-cxx")]
pub(crate) use config::RbdConfigOption;
#[cfg(feature = "experimental-open")]
pub use config::{
    rbd_config_image_list, rbd_config_image_list_cleanup, rbd_config_pool_list,
    rbd_config_pool_list_cleanup,
};
#[cfg(feature = "librbd-cxx")]
pub use encryption::{EncryptionSpec, Luks12FormatOptions, LuksFormatOptions};
#[cfg(feature = "experimental-write")]
pub use encryption::{rbd_encryption_format, rbd_encryption_load, rbd_encryption_load2};
#[cfg(feature = "experimental-open")]
mod children;
#[cfg(feature = "experimental-open")]
pub use children::{
    RbdChildInfo, rbd_list_child_cleanup, rbd_list_children, rbd_list_children_cleanup,
    rbd_list_children2, rbd_list_children3, rbd_list_descendants,
};
#[cfg(feature = "experimental-open")]
mod diff_iterate;
#[cfg(feature = "experimental-open")]
pub use diff_iterate::{rbd_diff_iterate, rbd_diff_iterate2, rbd_diff_iterate3};
#[cfg(feature = "experimental-open")]
pub(crate) mod migration;
#[cfg(feature = "experimental-write")]
pub(crate) mod migration_children;
#[cfg(feature = "experimental-write")]
mod migration_revert;
#[cfg(feature = "experimental-write")]
mod migration_store_rados;
#[cfg(feature = "experimental-open")]
mod namespace;
#[cfg(feature = "experimental-open")]
mod parent_group;
#[cfg(feature = "experimental-open")]
pub use migration::rbd_get_migration_source_spec;
#[cfg(feature = "experimental-open")]
mod group_snap;
#[cfg(feature = "experimental-open")]
pub use group_snap::{
    RbdGroupImageSnapInfo, RbdGroupSnapInfo, RbdGroupSnapInfo2, rbd_group_snap_get_info,
    rbd_group_snap_get_info_cleanup, rbd_group_snap_list, rbd_group_snap_list_cleanup,
    rbd_group_snap_list2, rbd_group_snap_list2_cleanup,
};
#[cfg(feature = "experimental-write")]
pub use group_snap::{
    rbd_group_snap_create, rbd_group_snap_create2, rbd_group_snap_remove, rbd_group_snap_rename,
    rbd_group_snap_rollback, rbd_group_snap_rollback_with_progress,
};
#[cfg(feature = "experimental-open")]
pub(crate) mod mirror_pool;
#[cfg(feature = "experimental-open")]
mod mirror_site_name;
#[cfg(feature = "experimental-open")]
pub(crate) mod quiesce;
#[cfg(feature = "experimental-open")]
mod update_watch;
mod watchers;
// The shared wire codec; every user is behind experimental-open/write.
#[cfg(feature = "experimental-open")]
pub(crate) mod wire;
#[cfg(feature = "experimental-open")]
pub use mirror_site_name::rbd_mirror_site_name_get;
#[cfg(feature = "experimental-write")]
pub use mirror_site_name::rbd_mirror_site_name_set;
#[cfg(feature = "experimental-open")]
pub use quiesce::{
    rbd_poll_io_events, rbd_quiesce_complete, rbd_quiesce_unwatch, rbd_quiesce_watch,
    rbd_set_image_notification,
};
#[cfg(feature = "experimental-open")]
pub use update_watch::{rbd_update_unwatch, rbd_update_watch};
#[cfg(feature = "experimental-open")]
mod mirror_peer_attrs;
#[cfg(feature = "experimental-open")]
pub use mirror_peer_attrs::{rbd_mirror_peer_get_attributes, rbd_mirror_peer_site_get_attributes};
#[cfg(feature = "experimental-write")]
pub use mirror_peer_attrs::{rbd_mirror_peer_set_attributes, rbd_mirror_peer_site_set_attributes};
#[cfg(feature = "experimental-open")]
pub use mirror_pool::{
    RbdMirrorPeer, RbdMirrorPeerSite, rbd_mirror_mode_get, rbd_mirror_peer_list,
    rbd_mirror_peer_list_cleanup, rbd_mirror_peer_site_list, rbd_mirror_peer_site_list_cleanup,
    rbd_mirror_remote_namespace_get, rbd_mirror_uuid_get,
};
#[cfg(feature = "experimental-write")]
pub use mirror_pool::{
    rbd_mirror_mode_set, rbd_mirror_peer_add, rbd_mirror_peer_remove, rbd_mirror_peer_set_client,
    rbd_mirror_peer_set_cluster, rbd_mirror_peer_site_add, rbd_mirror_peer_site_remove,
    rbd_mirror_peer_site_set_client_name, rbd_mirror_peer_site_set_direction,
    rbd_mirror_peer_site_set_name, rbd_mirror_remote_namespace_set,
};
#[cfg(feature = "experimental-open")]
mod mirror_image;
#[cfg(feature = "experimental-write")]
pub(crate) use mirror_image::journal_codec_errno;
#[cfg(feature = "experimental-open")]
mod mirror_image_info;
#[cfg(feature = "experimental-open")]
pub use mirror_image::{
    rbd_mirror_image_get_instance_id, rbd_mirror_image_get_mode, rbd_mirror_image_instance_id_list,
    rbd_mirror_image_instance_id_list_cleanup, rbd_mirror_image_status_summary,
};
#[cfg(feature = "experimental-open")]
pub use mirror_image_info::{
    rbd_mirror_image_get_info, rbd_mirror_image_get_info_cleanup, rbd_mirror_image_info_list,
    rbd_mirror_image_info_list_cleanup,
};
#[cfg(feature = "experimental-write")]
pub(crate) mod mirror_image_enable;
#[cfg(feature = "experimental-write")]
pub use mirror_image_enable::{
    rbd_mirror_image_disable, rbd_mirror_image_enable, rbd_mirror_image_enable2,
};
#[cfg(feature = "experimental-write")]
mod mirror_bootstrap;
#[cfg(feature = "librbd-cxx")]
pub use mirror_bootstrap::{rbd_mirror_peer_bootstrap_create, rbd_mirror_peer_bootstrap_import};
#[cfg(feature = "experimental-write")]
pub(crate) mod mirror_image_promote;
#[cfg(feature = "experimental-write")]
mod mirror_resync;
#[cfg(feature = "experimental-write")]
pub use mirror_image_promote::{rbd_mirror_image_demote, rbd_mirror_image_promote};
#[cfg(feature = "librbd-cxx")]
pub use mirror_resync::rbd_mirror_image_resync;
#[cfg(feature = "experimental-write")]
mod mirror_image_create_snapshot;
#[cfg(feature = "experimental-write")]
pub use mirror_image_create_snapshot::{
    rbd_mirror_image_create_snapshot, rbd_mirror_image_create_snapshot2,
};
#[cfg(feature = "experimental-open")]
mod mirror_status;
#[cfg(feature = "experimental-open")]
pub use mirror_status::{
    RbdMirrorImageGlobalStatus, RbdMirrorImageInfo, RbdMirrorImageSiteStatus,
    rbd_mirror_image_get_global_status, rbd_mirror_image_global_status_cleanup,
    rbd_mirror_image_global_status_list, rbd_mirror_image_global_status_list_cleanup,
};
#[cfg(feature = "experimental-aio")]
mod mirror_image_aio;
#[cfg(all(feature = "experimental-aio", feature = "experimental-write"))]
pub use mirror_image_aio::{
    rbd_aio_mirror_image_create_snapshot, rbd_aio_mirror_image_demote, rbd_aio_mirror_image_promote,
};
#[cfg(feature = "experimental-aio")]
pub use mirror_image_aio::{
    rbd_aio_mirror_image_get_global_status, rbd_aio_mirror_image_get_info,
    rbd_aio_mirror_image_get_mode, rbd_aio_mirror_image_get_status,
};
#[cfg(feature = "experimental-open")]
mod mirror_image_status;
#[cfg(feature = "experimental-open")]
pub use mirror_image_status::{
    RbdMirrorImageStatus, rbd_mirror_image_get_status, rbd_mirror_image_status_list,
    rbd_mirror_image_status_list_cleanup,
};
#[cfg(feature = "experimental-open")]
mod lock_list;
#[cfg(feature = "experimental-open")]
pub use lock_list::rbd_list_lockers;
#[cfg(feature = "experimental-open")]
mod invalidate_cache;
#[cfg(feature = "experimental-open")]
pub use invalidate_cache::rbd_invalidate_cache;
#[cfg(feature = "experimental-write")]
mod locks;
#[cfg(feature = "experimental-write")]
pub use locks::{rbd_lock_exclusive, rbd_lock_shared, rbd_unlock};
#[cfg(feature = "experimental-open")]
mod pool_metadata;
#[cfg(feature = "experimental-open")]
pub use parent_group::{
    RbdGroupInfo, RbdLinkedImageSpec, rbd_get_group, rbd_get_parent, rbd_get_parent_info,
    rbd_get_parent_info2, rbd_group_info_cleanup, rbd_linked_image_spec_cleanup,
    rbd_linked_image_spec_list_cleanup,
};
#[cfg(feature = "experimental-write")]
pub(crate) use pool_metadata::config_overrides;
#[cfg(feature = "experimental-open")]
mod snap_query;
#[cfg(feature = "experimental-open")]
mod snap_select;
#[cfg(feature = "experimental-write")]
pub(crate) fn open_read_only_by_snapshot_id(
    contexts: crate::rados_context::RadosContextPair,
    image_id: &[u8],
    snapshot_id: u64,
) -> Result<Box<ImageHandle>, std::ffi::c_int> {
    snap_select::open_read_only_by_snapshot_id(contexts, image_id, snapshot_id)
}
#[cfg(feature = "experimental-open")]
mod trash;
#[cfg(feature = "experimental-open")]
pub use trash::{
    RbdTrashImageInfo, rbd_trash_get, rbd_trash_get_cleanup, rbd_trash_list, rbd_trash_list_cleanup,
};
#[cfg(feature = "experimental-write")]
pub(crate) mod trash_write;
#[cfg(feature = "experimental-write")]
pub use trash_write::{
    rbd_trash_move, rbd_trash_purge, rbd_trash_purge_with_progress, rbd_trash_remove,
    rbd_trash_remove_with_progress, rbd_trash_restore,
};
#[cfg(feature = "experimental-write")]
mod pool_stats;
#[cfg(feature = "experimental-write")]
pub use pool_stats::{
    rbd_pool_init, rbd_pool_stats_create, rbd_pool_stats_destroy, rbd_pool_stats_get,
    rbd_pool_stats_option_add_uint64,
};
#[cfg(feature = "experimental-write")]
mod group;
#[cfg(feature = "experimental-write")]
pub use flatten::{rbd_flatten, rbd_flatten_with_progress};
#[cfg(feature = "librbd-cxx")]
pub use group::RbdGroupImageInfo;
#[cfg(feature = "experimental-write")]
pub use group::{
    rbd_group_create, rbd_group_get_id, rbd_group_image_add, rbd_group_image_list,
    rbd_group_image_list_cleanup, rbd_group_image_remove, rbd_group_image_remove_by_id,
    rbd_group_list, rbd_group_remove, rbd_group_rename,
};
#[cfg(feature = "experimental-write")]
pub use namespace::{rbd_namespace_create, rbd_namespace_remove};
#[cfg(feature = "experimental-open")]
pub use namespace::{rbd_namespace_exists, rbd_namespace_list};
#[cfg(feature = "librbd-cxx")]
pub(crate) use pool_metadata::{
    pool_metadata_get_bytes, pool_metadata_list_bytes, pool_metadata_remove_bytes,
    pool_metadata_set_bytes,
};
#[cfg(feature = "experimental-open")]
pub use pool_metadata::{rbd_pool_metadata_get, rbd_pool_metadata_list};
#[cfg(feature = "experimental-write")]
pub use pool_metadata::{rbd_pool_metadata_remove, rbd_pool_metadata_set};
#[cfg(feature = "experimental-write")]
pub use rebuild_object_map::rbd_rebuild_object_map;
#[cfg(feature = "experimental-write")]
pub use remove::{rbd_remove, rbd_remove_with_progress};
#[cfg(feature = "experimental-write")]
pub use rename::rbd_rename;
#[cfg(feature = "experimental-write")]
pub use snap_limit::{rbd_snap_get_limit, rbd_snap_set_limit};
#[cfg(feature = "experimental-write")]
pub use snap_mutate::{
    rbd_snap_create, rbd_snap_create2, rbd_snap_is_protected, rbd_snap_protect, rbd_snap_remove,
    rbd_snap_remove2, rbd_snap_rename, rbd_snap_unprotect,
};
#[cfg(feature = "librbd-cxx")]
pub use snap_mutate::{rbd_snap_remove_by_id, rbd_snap_rollback, rbd_snap_rollback_with_progress};
#[cfg(feature = "librbd-cxx")]
pub use snap_query::{
    RbdSnapGroupNamespace, RbdSnapMirrorNamespace, RbdSnapNamespaceType, RbdSnapTrashNamespace,
    rbd_snap_get_group_namespace, rbd_snap_get_mirror_namespace, rbd_snap_get_namespace_type,
    rbd_snap_get_trash_namespace, rbd_snap_get_trash_namespace2, rbd_snap_group_namespace_cleanup,
    rbd_snap_mirror_namespace_cleanup, rbd_snap_trash_namespace_cleanup,
};
#[cfg(feature = "experimental-open")]
pub use snap_query::{
    RbdSnapInfo, RbdSnapSpec, rbd_snap_exists, rbd_snap_get_id, rbd_snap_get_name,
    rbd_snap_get_timestamp, rbd_snap_list, rbd_snap_list_end, rbd_snap_spec_cleanup,
};
#[cfg(feature = "experimental-open")]
pub use snap_select::{rbd_snap_set, rbd_snap_set_by_id};
#[cfg(feature = "experimental-write")]
pub use sparsify::{rbd_sparsify, rbd_sparsify_with_progress};
#[cfg(feature = "experimental-write")]
mod write;
#[cfg(feature = "librbd-cxx")]
pub(crate) use metadata::{
    metadata_get_bytes, metadata_list_bytes, metadata_remove_bytes, metadata_set_bytes,
};
#[cfg(feature = "experimental-write")]
pub use metadata::{rbd_metadata_get, rbd_metadata_list, rbd_metadata_remove, rbd_metadata_set};
#[cfg(feature = "librbd-cxx")]
pub(crate) use watchers::{
    ImageWatcher as RbdImageWatcher, rbd_watchers_list, rbd_watchers_list_cleanup,
};
#[cfg(all(feature = "experimental-write", feature = "experimental-aio"))]
pub(crate) use write::open_public;
#[cfg(all(feature = "experimental-aio", feature = "librbd-cxx"))]
pub(crate) use write::{aio_write_vectored, rbd_aio_compare_and_writev};
#[cfg(feature = "librbd-cxx")]
pub(crate) use write::{compare_and_write_vectored, write_vectored};
#[cfg(all(feature = "experimental-aio", feature = "librbd-cxx"))]
pub(crate) use write::{rbd_aio_discard, rbd_aio_write_zeroes, rbd_aio_writesame};
#[cfg(all(feature = "experimental-write", feature = "experimental-aio"))]
pub use write::{
    rbd_aio_flush, rbd_aio_write, rbd_aio_write_with_crc32c, rbd_aio_write2, rbd_aio_writev,
};
#[cfg(feature = "librbd-cxx")]
pub use write::{rbd_discard, rbd_write_zeroes, rbd_writesame};
#[cfg(feature = "experimental-write")]
pub use write::{
    rbd_flush, rbd_open, rbd_open_by_id, rbd_resize, rbd_resize_with_progress, rbd_resize2,
    rbd_write, rbd_write2,
};

#[cfg(feature = "experimental-write")]
use crate::FlatImageWriter;
#[cfg(feature = "experimental-write")]
use crate::rados_context::AdminOp;
use crate::rados_context::{
    ClassReadError, ContextError, HeadObserveError, ImageHeadObservation, ImageHeadObserveError,
    LegacyObserveError, RadosContextPair, SnapshotObserveError, restart_on_header_change,
};
#[cfg(feature = "experimental-open")]
use crate::rados_context::{ImageUpdates, UpdateWatch};
use rustyrados::diag;
#[cfg(feature = "experimental-write")]
use rustyrbd::write_around::Admission;
use rustyrbd::{
    DataLocator, HeadObservationError, HeadRefreshError, ImageLayout, ImageTimestamp,
    ImageTimestamps, QueryError, SnapshotInfo, SnapshotInputs, SnapshotNamespace,
    SnapshotObservation, SnapshotObservationError, SnapshotRefreshError, Versioned,
};
#[cfg(feature = "experimental-write")]
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::{
    collections::HashSet,
    ffi::{CStr, c_char, c_int, c_void},
    ptr,
};

/// Build the image head object name (`rbd_header.<image_id>`).
#[cfg(feature = "experimental-open")]
pub(crate) fn head_object_name(image_id: &[u8]) -> Result<std::ffi::CString, c_int> {
    let mut bytes = b"rbd_header.".to_vec();
    bytes.extend_from_slice(image_id);
    std::ffi::CString::new(bytes).map_err(|_| -libc::EINVAL)
}

/// Read generations rotate only for an INTERNAL load barrier. Ordinary read
/// submission/completion updates existing counters without allocating entries.
#[cfg(feature = "experimental-write")]
#[derive(Debug)]
struct ReadGenerations {
    current: u64,
    pending: Vec<(u64, usize)>,
}

#[cfg(feature = "experimental-write")]
impl Default for ReadGenerations {
    fn default() -> Self {
        Self {
            current: 0,
            pending: vec![(0, 0)],
        }
    }
}

#[cfg(feature = "experimental-write")]
impl ReadGenerations {
    fn reserve(&mut self, generation: u64) -> Result<(), c_int> {
        let (_, pending) = self
            .pending
            .iter_mut()
            .find(|(id, _)| *id == generation)
            .expect("live read generation");
        *pending = pending.checked_add(1).ok_or(-libc::EOVERFLOW)?;
        Ok(())
    }

    fn capture(&mut self) -> Result<u64, c_int> {
        let next = self.current.checked_add(1).ok_or(-libc::EOVERFLOW)?;
        let fence = self.current;
        self.pending.retain(|(_, pending)| *pending != 0);
        self.pending.push((next, 0));
        self.current = next;
        Ok(fence)
    }

    fn complete(&mut self, generation: u64) -> bool {
        let (_, pending) = self
            .pending
            .iter_mut()
            .find(|(id, _)| *id == generation)
            .expect("live read generation");
        *pending = pending.checked_sub(1).expect("read generation underflow");
        *pending == 0 && generation < self.current
    }

    fn pending_through(&self, fence: u64) -> bool {
        self.pending
            .iter()
            .any(|(id, pending)| *id <= fence && *pending != 0)
    }
}

#[derive(Debug, Default)]
struct ActivityState {
    closing: bool,
    close_committed: bool,
    /// Accepted DATA mutations retain recovery until they settle.
    #[cfg(feature = "experimental-write")]
    pending_data: usize,
    #[cfg(feature = "experimental-write")]
    recovery_shutdown: bool,
    /// In-flight operations. They may still use the image's writer and ioctxs.
    pending: usize,
    #[cfg(feature = "experimental-write")]
    read_generations: ReadGenerations,
    /// In-flight user callbacks. They keep the image alive across its close.
    #[cfg(feature = "experimental-aio")]
    pending_callbacks: usize,
    /// The image owner a pending user callback still keeps alive.
    #[cfg(feature = "experimental-aio")]
    deferred_owner: Option<DeferredOwner>,
    #[cfg(feature = "experimental-write")]
    next_write: u64,
    #[cfg(feature = "experimental-write")]
    completed_write: u64,
    /// Admitted serial write tickets not yet completed. A pipelined write is
    /// admitted only while this is zero: it never passes a serial write.
    #[cfg(feature = "experimental-write")]
    serial_inflight: u64,
    /// A serial write whose progress callback permits watch recovery to drain
    /// the prefix before that write, while keeping later writes queued.
    #[cfg(feature = "experimental-write")]
    recovery_progress_ticket: Option<u64>,
    #[cfg(feature = "experimental-write")]
    completed_out_of_order: BTreeSet<u64>,
    /// Accepted writes include AIO work not yet admitted through recovery.
    #[cfg(feature = "experimental-write")]
    next_submission: u64,
    #[cfg(feature = "experimental-write")]
    admitted_submission: u64,
    #[cfg(feature = "experimental-write")]
    cancelled_submissions: BTreeSet<u64>,
    #[cfg(feature = "experimental-write")]
    completed_submission: u64,
    #[cfg(feature = "experimental-write")]
    completed_submissions_out_of_order: BTreeSet<u64>,
    #[cfg(feature = "experimental-write")]
    recovering: bool,
    /// Submission sequences of operations reserved through
    /// [`ImageActivity::reserve_write_blocking_owner_acquisition`]: a DATA
    /// submission sequenced after the lowest of them that needs an owner
    /// acquisition waits until it retires. Earlier submissions proceed, so
    /// the operation's own in-order admission never waits on a held write.
    #[cfg(feature = "experimental-write")]
    owner_acquisition_blocks: BTreeSet<u64>,
    #[cfg(feature = "experimental-write")]
    recovery_error: c_int,
    #[cfg(feature = "experimental-write")]
    snapshot_selected: bool,
    /// Client cache admission (write-around, adr 0694-rustyrbd-client-cache).
    #[cfg(feature = "experimental-write")]
    write_around: rustyrbd::write_around::WriteAround,
    /// First failure of an early-acknowledged write, with the submission
    /// sequence of that write. The first USER flush covering the sequence
    /// returns and clears it; nothing else consumes it.
    #[cfg(feature = "experimental-write")]
    early_failure: Option<(u64, c_int)>,
}

#[cfg(feature = "experimental-write")]
fn recovery_is_closing(state: &ActivityState) -> bool {
    state.recovery_shutdown || (state.closing && !state.close_committed && state.pending_data == 0)
}

/// The image owner that a pending user callback still keeps alive. It is
/// published under the activity lock and taken by the last callback, so only
/// one thread owns it at a time.
#[cfg(feature = "experimental-aio")]
struct DeferredOwner(Box<dyn FnOnce() + Send>);

#[cfg(feature = "experimental-aio")]
impl DeferredOwner {
    /// Drop the deferred owner.
    fn release(self) {
        (self.0)();
    }
}

#[cfg(feature = "experimental-aio")]
impl std::fmt::Debug for DeferredOwner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DeferredOwner")
    }
}

/// An image owner that moves to the thread that drops it.
struct ImageOwner(Box<ImageHandle>);

impl ImageOwner {
    /// Drop the image and its private ioctxs.
    fn drop_image(self) {
        drop(self.0);
    }
}

// SAFETY: the owner is handed over once, after the image's operations
// drained and the image refused new work. The receiving thread is the last
// callback of that image, so the image is not used concurrently.
unsafe impl Send for ImageOwner {}

#[derive(Debug, Default)]
pub(crate) struct ImageActivity {
    state: Mutex<ActivityState>,
    drained: crate::waiter_condvar::WaiterCondvar,
    #[cfg(feature = "experimental-write")]
    recovery: Mutex<Option<Arc<crate::writer_recovery::WriterRecovery>>>,
    #[cfg(feature = "experimental-write")]
    managed: Mutex<Option<Arc<crate::rados_context::ManagedOwner>>>,
    #[cfg(feature = "experimental-write")]
    admin: Mutex<Option<Arc<crate::rados_context::AdminService>>>,
    #[cfg(feature = "experimental-write")]
    admin_requests: Mutex<Option<Arc<rustyrbd::AdminRequests>>>,
}

impl ImageActivity {
    fn lock(&self) -> std::sync::MutexGuard<'_, ActivityState> {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn image_close_committed(&self) -> bool {
        self.lock().close_committed
    }

    #[cfg(all(test, feature = "experimental-write"))]
    pub(crate) fn completed_write_for_test(&self) -> u64 {
        self.lock().completed_write
    }

    pub(crate) fn reserve(self: &Arc<Self>) -> Result<ReadPermit, c_int> {
        let mut state = self.lock();
        if state.closing {
            return Err(-libc::ESHUTDOWN);
        }
        let pending = state.pending.checked_add(1).ok_or(-libc::EOVERFLOW)?;
        #[cfg(feature = "experimental-write")]
        let read_generation = state.read_generations.current;
        #[cfg(feature = "experimental-write")]
        state.read_generations.reserve(read_generation)?;
        state.pending = pending;
        Ok(ReadPermit {
            activity: Arc::clone(self),
            released: false,
            #[cfg(feature = "experimental-write")]
            read_generation: Some(read_generation),
        })
    }

    #[cfg(feature = "experimental-write")]
    pub(crate) fn bind_writer_recovery(self: &Arc<Self>, writer: &Arc<Mutex<FlatImageWriter>>) {
        let recovery = crate::writer_recovery::WriterRecovery::new(self, writer);
        let weak = Arc::downgrade(&recovery);
        let writer = writer.lock().unwrap_or_else(|p| p.into_inner());
        writer.attach_recovery(Arc::new(move || {
            if let Some(recovery) = weak.upgrade() {
                recovery.request();
            }
        }));
        *self
            .admin_requests
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = writer.admin_requests().ok();
    }

    #[cfg(feature = "experimental-write")]
    fn managed_owner(&self) -> Option<Arc<crate::rados_context::ManagedOwner>> {
        self.managed
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    #[cfg(feature = "experimental-write")]
    fn data_admission(&self) -> Result<bool, c_int> {
        self.managed
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map_or(Ok(false), |managed| managed.data_admission())
    }

    #[cfg(feature = "experimental-write")]
    pub(crate) fn install_managed_owner(&self, managed: Arc<crate::rados_context::ManagedOwner>) {
        *self.managed.lock().unwrap_or_else(|p| p.into_inner()) = Some(managed);
    }

    #[cfg(feature = "experimental-write")]
    pub(crate) fn install_writer_recovery(
        &self,
        recovery: Arc<crate::writer_recovery::WriterRecovery>,
    ) {
        *self.recovery.lock().unwrap_or_else(|p| p.into_inner()) = Some(recovery);
    }

    /// Submit without waiting so group coordination can acquire every member
    /// before joining any result. This does not install a public lock policy.
    #[cfg(feature = "experimental-write")]
    fn submit_managed_acquire(
        &self,
    ) -> Result<Arc<crate::writer_recovery::OwnerCompletion>, c_int> {
        self.recovery
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
            .ok_or(-libc::EINVAL)?
            .acquire_cohort()
    }

    #[cfg(feature = "experimental-write")]
    pub(crate) fn acquire_managed_owner(&self) -> c_int {
        let recovery = self
            .recovery
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        recovery.map_or(-libc::EINVAL, |recovery| recovery.acquire())
    }

    #[cfg(feature = "experimental-write")]
    pub(crate) fn release_managed_owner(&self) -> c_int {
        let recovery = self
            .recovery
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        recovery.map_or(-libc::EINVAL, |recovery| recovery.release_explicit())
    }

    #[cfg(feature = "experimental-write")]
    fn wake_writer_recovery(&self) {
        let recovery = self
            .recovery
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(recovery) = recovery {
            recovery.wake();
        }
    }

    #[cfg(feature = "experimental-write")]
    pub(crate) fn snapshot_selected_for_operations(&self) -> bool {
        self.lock().snapshot_selected
    }

    #[cfg(feature = "experimental-write")]
    pub(crate) fn seal_operations(&self) {
        let mut state = self.lock();
        state.closing = true;
        state.close_committed = true;
        state.recovery_shutdown = true;
        self.drained.notify_all();
        drop(state);
        self.wake_writer_recovery();
    }

    #[cfg(feature = "experimental-write")]
    pub(crate) fn operations_closing(&self) -> bool {
        self.lock().closing
    }

    /// Recovery remains available to DATA mutations accepted before close until they drain.
    #[cfg(feature = "experimental-write")]
    pub(crate) fn recovery_closing(&self) -> bool {
        recovery_is_closing(&self.lock())
    }

    /// [`Self::reserve_write`] for an administrative operation that installs
    /// a temporary journal policy around its owner acquisitions: a DATA
    /// write sequenced after it that would acquire the managed owner waits
    /// (not refused) until the permit drops, then runs under the committed
    /// state, as stock librbd's blocked writes do. The block is registered
    /// in the same critical section as the sequence, so no later write
    /// slips in between; writes that need no acquisition are already
    /// ordered behind the operation's serial turn.
    #[cfg(feature = "experimental-write")]
    pub(crate) fn reserve_write_blocking_owner_acquisition(
        self: &Arc<Self>,
    ) -> Result<WriteActivityPermit, c_int> {
        self.reserve_submission(false, false, None, true)?.admit()
    }

    #[cfg(feature = "experimental-write")]
    pub(crate) fn begin_writer_recovery(&self) -> Result<u64, c_int> {
        let mut state = self.lock();
        if recovery_is_closing(&state) {
            return Err(-libc::ESHUTDOWN);
        }
        state.recovering = true;
        state.recovery_error = 0;
        Ok(state.next_write)
    }

    #[cfg(feature = "experimental-write")]
    pub(crate) fn finish_writer_recovery(&self, status: c_int) {
        let mut state = self.lock();
        state.recovery_error = status;
        state.recovering = false;
        self.drained.notify_all();
    }

    #[cfg(feature = "experimental-write")]
    pub(crate) fn wait_recovery_write_fence(&self, fence: u64) -> Result<(), c_int> {
        let mut state = self.lock();
        while !recovery_is_closing(&state)
            && state.completed_write < recovery_wait_fence(&state, fence)
        {
            state = self.drained.wait(state).unwrap_or_else(|p| p.into_inner());
        }
        if recovery_is_closing(&state) {
            Err(-libc::ESHUTDOWN)
        } else {
            Ok(())
        }
    }

    #[cfg(feature = "experimental-write")]
    fn mark_recovery_progress(&self, ticket: u64) {
        let mut state = self.lock();
        debug_assert!(state.recovery_progress_ticket.is_none());
        state.recovery_progress_ticket = Some(ticket);
        self.drained.notify_all();
    }

    #[cfg(feature = "experimental-write")]
    fn clear_recovery_progress(&self, ticket: u64) {
        let mut state = self.lock();
        if state.recovery_progress_ticket == Some(ticket) {
            state.recovery_progress_ticket = None;
            self.drained.notify_all();
        }
    }

    /// Accept one user callback for this image.
    ///
    /// A callback is not an operation: it may still run after the image was
    /// closed, and it keeps the image alive until it returns.
    #[cfg(feature = "experimental-aio")]
    pub(crate) fn reserve_callback(self: &Arc<Self>) -> Result<CallbackPermit, c_int> {
        let mut state = self.lock();
        if state.closing {
            return Err(-libc::ESHUTDOWN);
        }
        state.pending_callbacks = state
            .pending_callbacks
            .checked_add(1)
            .ok_or(-libc::EOVERFLOW)?;
        Ok(CallbackPermit(Arc::clone(self)))
    }

    #[cfg(feature = "experimental-write")]
    pub(crate) fn reserve_write(self: &Arc<Self>) -> Result<WriteActivityPermit, c_int> {
        self.reserve_serial_write(false)
    }

    /// Selected-revision metadata repair is serial with data writes but does
    /// not authorize DATA writes to an immutable snapshot. The caller checks
    /// the public open kind and operation-specific admission separately.
    #[cfg(feature = "experimental-write")]
    pub(crate) fn reserve_snapshot_metadata_write(
        self: &Arc<Self>,
    ) -> Result<WriteActivityPermit, c_int> {
        self.reserve_serial_write(true)
    }

    #[cfg(feature = "experimental-write")]
    fn reserve_serial_write(
        self: &Arc<Self>,
        permit_snapshot: bool,
    ) -> Result<WriteActivityPermit, c_int> {
        self.reserve_write_submission(permit_snapshot)?.admit()
    }

    /// Pin and sequence a write without waiting for recovery or an earlier
    /// submitter. AIO transfers this reservation to its started worker.
    #[cfg(feature = "experimental-write")]
    pub(crate) fn reserve_write_submission(
        self: &Arc<Self>,
        permit_snapshot: bool,
    ) -> Result<WriteSubmission, c_int> {
        self.reserve_submission(permit_snapshot, false, None, false)
    }

    /// Retain recovery for a DATA mutation accepted before close.
    #[cfg(feature = "experimental-write")]
    pub(crate) fn reserve_data_submission(self: &Arc<Self>) -> Result<WriteSubmission, c_int> {
        self.reserve_submission(false, true, None, false)
    }

    /// [`Self::reserve_data_submission`] for a plain image write of `length`
    /// bytes at `offset`: the client cache decides, in submission order and
    /// under the same lock, whether the write is tracked (acknowledged early
    /// within the `rbd_cache_max_dirty` budget, else on its own commit, both
    /// pipelined), held to the serial path by an overlapping tracked write,
    /// or passive (untouched legacy path). `fua` marks a write-through write.
    #[cfg(all(feature = "experimental-aio", feature = "experimental-write"))]
    pub(crate) fn reserve_data_write(
        self: &Arc<Self>,
        offset: u64,
        length: u64,
        fua: bool,
    ) -> Result<WriteSubmission, c_int> {
        self.reserve_submission(false, true, Some((offset, length, fua)), false)
    }

    /// Install the client cache configuration read at open.
    #[cfg(feature = "experimental-write")]
    pub(crate) fn configure_client_cache(&self, config: rustyrbd::write_around::CacheConfig) {
        self.lock().write_around = config.write_around();
    }

    #[cfg(feature = "experimental-write")]
    fn reserve_submission(
        self: &Arc<Self>,
        permit_snapshot: bool,
        data: bool,
        extent: Option<(u64, u64, bool)>,
        block_owner_acquisition: bool,
    ) -> Result<WriteSubmission, c_int> {
        let mut state = self.lock();
        if state.closing {
            return Err(-libc::ESHUTDOWN);
        }
        if state.snapshot_selected && !permit_snapshot {
            return Err(-libc::EROFS);
        }
        let sequence = state
            .next_submission
            .checked_add(1)
            .ok_or(-libc::EOVERFLOW)?;
        let pending = state.pending.checked_add(1).ok_or(-libc::EOVERFLOW)?;
        let pending_data = if data {
            state.pending_data.checked_add(1).ok_or(-libc::EOVERFLOW)?
        } else {
            state.pending_data
        };
        let admission =
            extent.map(|(offset, length, fua)| state.write_around.admit(offset, length, fua));
        let flight = match admission {
            Some(Admission::Track(flight)) => Some(flight),
            _ => None,
        };
        state.pending = pending;
        state.pending_data = pending_data;
        state.next_submission = sequence;
        if block_owner_acquisition {
            state.owner_acquisition_blocks.insert(sequence);
        }
        Ok(WriteSubmission {
            pin: ReadPermit {
                activity: Arc::clone(self),
                released: false,
                read_generation: None,
            },
            sequence,
            permit_snapshot,
            data,
            ticket: None,
            pipelined: false,
            flight,
            #[cfg(feature = "experimental-aio")]
            held: matches!(admission, Some(Admission::Held)),
            failure: 0,
            block_owner_acquisition,
        })
    }

    #[cfg(feature = "experimental-write")]
    pub(crate) fn reserve_flush(self: &Arc<Self>) -> Result<(ReadPermit, u64), c_int> {
        let mut state = self.lock();
        if state.closing {
            return Err(-libc::ESHUTDOWN);
        }
        state.pending = state.pending.checked_add(1).ok_or(-libc::EOVERFLOW)?;
        // A USER flush is the one-way activation trigger of the client cache;
        // internal drains ([`Self::reserve_internal_flush`]) never reach it.
        state.write_around.latch();
        #[cfg(feature = "experimental-write")]
        let fence = state.next_submission;
        #[cfg(not(feature = "experimental-write"))]
        let fence = 0;
        Ok((
            ReadPermit {
                activity: Arc::clone(self),
                released: false,
                read_generation: None,
            },
            fence,
        ))
    }

    /// Capture accepted reads and writes atomically; this pin is excluded
    /// from both prefixes. Reads accepted later do not prolong the barrier.
    #[cfg(feature = "experimental-write")]
    fn reserve_internal_flush(self: &Arc<Self>) -> Result<(ReadPermit, u64, u64), c_int> {
        let mut state = self.lock();
        if state.closing {
            return Err(-libc::ESHUTDOWN);
        }
        let pending = state.pending.checked_add(1).ok_or(-libc::EOVERFLOW)?;
        let reads = state.read_generations.capture()?;
        let writes = state.next_submission;
        state.pending = pending;
        Ok((
            ReadPermit {
                activity: Arc::clone(self),
                released: false,
                read_generation: None,
            },
            reads,
            writes,
        ))
    }

    #[cfg(feature = "experimental-write")]
    fn wait_internal_flush(&self, reads: u64, writes: u64) {
        let mut state = self.lock();
        while state.read_generations.pending_through(reads) || state.completed_submission < writes {
            state = self.drained.wait(state).unwrap_or_else(|p| p.into_inner());
        }
    }

    #[cfg(feature = "experimental-write")]
    pub(crate) fn wait_write_fence(&self, ticket: u64) {
        let mut state = self.lock();
        while state.completed_write < ticket {
            state = self
                .drained
                .wait(state)
                .unwrap_or_else(|poison| poison.into_inner());
        }
    }

    #[cfg(all(feature = "experimental-write", feature = "experimental-aio"))]
    pub(crate) fn submission_fence_settled(&self, sequence: u64) -> bool {
        self.lock().completed_submission >= sequence
    }

    #[cfg(feature = "experimental-write")]
    pub(crate) fn wait_submission_fence(&self, sequence: u64) {
        let mut state = self.lock();
        while state.completed_submission < sequence {
            state = self.drained.wait(state).unwrap_or_else(|p| p.into_inner());
        }
    }

    /// USER flush first drains its accepted write prefix, then applies DATA
    /// policy before waiting for owner work. Standard refusal must not join
    /// a pending manual acquisition. Internal release drains use only their
    /// original execution prefix and bypass this application policy.
    #[cfg(feature = "experimental-write")]
    pub(crate) fn wait_user_flush(&self, ticket: u64) -> Result<(), c_int> {
        let mut state = self.lock();
        loop {
            if state.closing {
                return Err(-libc::ESHUTDOWN);
            }
            if state.completed_submission >= ticket {
                if self.data_admission()? {
                    drop(state);
                    let status = self.acquire_managed_owner();
                    if status < 0 {
                        return Err(status);
                    }
                    state = self.lock();
                    continue;
                }
                if state.recovering {
                    state = self.drained.wait(state).unwrap_or_else(|p| p.into_inner());
                    continue;
                }
                if state.recovery_error != 0 {
                    return Err(state.recovery_error);
                }
                // The first flush covering a failed early-acknowledged write
                // returns its error; the error is cleared once delivered.
                return match state.early_failure {
                    Some((sequence, status)) if sequence <= ticket => {
                        state.early_failure = None;
                        Err(status)
                    }
                    _ => Ok(()),
                };
            }
            state = self.drained.wait(state).unwrap_or_else(|p| p.into_inner());
        }
    }

    #[cfg(feature = "experimental-write")]
    pub(crate) fn select_snapshot_after_writes(&self) {
        let mut state = self.lock();
        state.snapshot_selected = true;
        let prior = state.next_write;
        drop(state);
        self.wake_writer_recovery();
        let mut state = self.lock();
        while state.completed_write < prior {
            state = self
                .drained
                .wait(state)
                .unwrap_or_else(|poison| poison.into_inner());
        }
    }

    #[cfg(feature = "experimental-write")]
    pub(crate) fn select_head(&self) {
        self.lock().snapshot_selected = false;
    }

    #[cfg(feature = "experimental-aio")]
    pub(crate) fn mark_closing(&self) -> Result<(), c_int> {
        let mut state = self.lock();
        if state.closing {
            return Err(-libc::EINVAL);
        }
        state.closing = true;
        self.drained.notify_all();
        drop(state);
        #[cfg(feature = "experimental-write")]
        if let Some(requests) = self
            .admin_requests
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
        {
            requests.cancel_pending();
        }
        #[cfg(feature = "experimental-write")]
        self.wake_writer_recovery();
        Ok(())
    }

    #[cfg(feature = "experimental-aio")]
    pub(crate) fn cancel_close(&self) {
        self.lock().closing = false;
        #[cfg(feature = "experimental-write")]
        {
            let recovery = self
                .recovery
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            if let Some(recovery) = recovery {
                recovery.resume_cancelled_close();
            }
        }
    }

    /// Refuse new work and wait for the in-flight operations.
    ///
    /// A user callback is not an operation. It may still run when this
    /// returns, and the image owner stays alive until the last callback ends.
    /// Accepted DATA mutations retain ownership recovery until they settle; new work
    /// is refused and outstanding admin requests are cancelled first.
    pub(crate) fn close_and_wait_operations(&self) {
        {
            let mut state = self.lock();
            state.closing = true;
            state.close_committed = true;
            self.drained.notify_all();
        }
        #[cfg(all(feature = "experimental-write", feature = "lab-diagnostics"))]
        crate::writer_recovery::lab_close_started();
        #[cfg(feature = "experimental-write")]
        if let Some(requests) = self
            .admin_requests
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
        {
            requests.close();
        }
        #[cfg(feature = "experimental-write")]
        let admin = self.admin.lock().unwrap_or_else(|p| p.into_inner()).take();
        #[cfg(feature = "experimental-write")]
        if let Some(admin) = &admin {
            admin.seal();
        }
        #[cfg(feature = "experimental-write")]
        {
            // Refuse new work, but keep recovery alive for accepted DATA mutations.
            let mut state = self.lock();
            while state.pending_data != 0 {
                state = self.drained.wait(state).unwrap_or_else(|p| p.into_inner());
            }
            state.recovery_shutdown = true;
            self.drained.notify_all();
        }
        #[cfg(feature = "experimental-write")]
        {
            // close() wakes owner work through this activity. Do not retain
            // the registry mutex through that callback (an if-let temporary
            // would remain locked until the end of its body).
            let recovery = self
                .recovery
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            if let Some(recovery) = recovery {
                recovery.close();
            }
        }
        #[cfg(feature = "experimental-write")]
        {
            if let Some(admin) = admin {
                admin.close();
            }
        }
        let mut state = self.lock();
        while state.pending != 0 {
            state = self
                .drained
                .wait(state)
                .unwrap_or_else(|poison| poison.into_inner());
        }
        #[cfg(feature = "experimental-write")]
        if let Some((_, status)) = state.early_failure.take() {
            // Close completes 0: an early-acknowledged write that failed and
            // no flush reported is only logged (write-around contract).
            diag!(
                "WARNING RBD early-acknowledged write failed ({status}) and no flush reported it before close"
            );
        }
    }

    /// Release the image owner now, or after the last pending callback.
    #[cfg(feature = "experimental-aio")]
    pub(crate) fn release_owner(self: &Arc<Self>, owner: Box<dyn FnOnce() + Send>) {
        let mut state = self.lock();
        if state.pending_callbacks == 0 {
            drop(state);
            owner();
            return;
        }
        // A pending user callback still runs against this image. The owner
        // moves to the activity and the last callback drops it.
        state.deferred_owner = Some(DeferredOwner(owner));
    }

    /// Release the image owner immediately when no callback boundary exists.
    #[cfg(not(feature = "experimental-aio"))]
    pub(crate) fn release_owner(self: &Arc<Self>, owner: Box<dyn FnOnce() + Send>) {
        owner();
    }
}

/// One in-flight operation. It keeps the image's writer and ioctxs alive.
pub(crate) struct ReadPermit {
    activity: Arc<ImageActivity>,
    released: bool,
    #[cfg(feature = "experimental-write")]
    read_generation: Option<u64>,
}

/// One in-flight user callback. It keeps the image alive across its close.
#[cfg(feature = "experimental-aio")]
#[derive(Debug)]
pub(crate) struct CallbackPermit(Arc<ImageActivity>);

/// The pin that keeps the image alive across a user callback.
///
/// The pin is shared: the operation worker and the failure delivery both hold
/// it, and the callback releases it when it returns. Releasing twice is
/// harmless; the first release frees the image.
#[cfg(feature = "experimental-aio")]
#[derive(Clone, Debug)]
pub(crate) struct CallbackPin {
    permit: Arc<Mutex<Option<CallbackPermit>>>,
}

#[cfg(feature = "experimental-aio")]
impl CallbackPin {
    /// Reserve the pin for one user callback of this image.
    pub(crate) fn reserve(activity: &Arc<ImageActivity>) -> Result<Self, c_int> {
        Ok(Self {
            permit: Arc::new(Mutex::new(Some(activity.reserve_callback()?))),
        })
    }

    /// Release the pin once the callback returned.
    pub(crate) fn release(&self) {
        let permit = self
            .permit
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .take();
        drop(permit);
    }
}

#[cfg(feature = "experimental-write")]
pub(crate) struct WriteActivityPermit {
    submission: WriteSubmission,
}

#[cfg(feature = "experimental-write")]
impl WriteActivityPermit {
    /// Retire the write with the failure of an early-acknowledged write (0
    /// when it committed or was not acknowledged early): the failure becomes
    /// the pending error of the next covering flush.
    #[cfg(feature = "experimental-aio")]
    pub(crate) fn settle(mut self, failure: c_int) {
        self.submission.failure = failure;
    }

    pub(crate) fn wait_turn(&self) {
        self.submission
            .pin
            .activity
            .wait_write_fence(self.submission.ticket.expect("admitted write has a ticket") - 1);
    }

    /// Allow a recovery worker to drain the prefix before this ticket while
    /// its progress callback runs. The ticket remains active, so later writes
    /// cannot pass the operation while recovery restores ownership.
    pub(crate) fn progress(&self, callback: impl FnOnce() -> c_int) -> c_int {
        let ticket = self.submission.ticket.expect("admitted write has a ticket");
        let activity = &self.submission.pin.activity;
        activity.mark_recovery_progress(ticket);
        let _progress = RecoveryProgressTicket { activity, ticket };
        callback()
    }
}

#[cfg(feature = "experimental-write")]
struct RecoveryProgressTicket<'a> {
    activity: &'a ImageActivity,
    ticket: u64,
}

#[cfg(feature = "experimental-write")]
impl Drop for RecoveryProgressTicket<'_> {
    fn drop(&mut self) {
        self.activity.clear_recovery_progress(self.ticket);
    }
}

#[cfg(feature = "experimental-write")]
fn recovery_wait_fence(state: &ActivityState, fence: u64) -> u64 {
    state
        .recovery_progress_ticket
        .filter(|ticket| *ticket <= fence)
        .map_or(fence, |ticket| fence.min(ticket.saturating_sub(1)))
}

#[cfg(feature = "experimental-write")]
pub(crate) struct WriteSubmission {
    pin: ReadPermit,
    sequence: u64,
    permit_snapshot: bool,
    data: bool,
    ticket: Option<u64>,
    /// Admitted by [`WriteSubmission::admit_pipelined`]: never waits for its
    /// turn and is not counted in `serial_inflight`.
    pipelined: bool,
    /// Tracked by the client cache until this submission drops.
    flight: Option<rustyrbd::write_around::Flight>,
    /// An overlapping tracked write held this write: it takes the serial path,
    /// which waits for every earlier write to commit, and completes on its own
    /// commit.
    #[cfg(feature = "experimental-aio")]
    held: bool,
    /// Failure of the early-acknowledged write this submission carried.
    failure: c_int,
    /// Registered in `owner_acquisition_blocks` until this submission drops.
    block_owner_acquisition: bool,
}

#[cfg(feature = "experimental-write")]
impl WriteSubmission {
    /// Accepted order used to index the image's worker queue.
    #[cfg(feature = "experimental-aio")]
    pub(crate) fn sequence_for_worker(&self) -> u64 {
        self.sequence
    }

    /// A later queued write cannot occupy the worker needed by its predecessor.
    #[cfg(feature = "experimental-aio")]
    pub(crate) fn worker_readiness(&self) -> Box<dyn Fn() -> bool + Send + Sync> {
        let activity = Arc::clone(&self.pin.activity);
        let sequence = self.sequence;
        Box::new(move || activity.lock().admitted_submission.checked_add(1) == Some(sequence))
    }

    pub(crate) fn admit(self) -> Result<WriteActivityPermit, c_int> {
        self.admit_checked(None::<fn() -> Result<(), c_int>>)
    }
    pub(crate) fn admit_data(
        self,
        validate: impl FnMut() -> Result<(), c_int>,
    ) -> Result<WriteActivityPermit, c_int> {
        self.admit_checked(Some(validate))
    }
    fn admit_checked(
        mut self,
        mut validate: Option<impl FnMut() -> Result<(), c_int>>,
    ) -> Result<WriteActivityPermit, c_int> {
        let activity = &self.pin.activity;
        let mut state = activity.lock();
        let ticket = loop {
            if state.closing && !self.data {
                break Err(-libc::ESHUTDOWN);
            }
            if state.snapshot_selected && !self.permit_snapshot {
                break Err(-libc::EROFS);
            }
            if let Some(validate) = &mut validate
                && activity.data_admission() != Ok(false)
            {
                if state
                    .owner_acquisition_blocks
                    .first()
                    .is_some_and(|blocker| *blocker < self.sequence)
                {
                    state = activity
                        .drained
                        .wait(state)
                        .unwrap_or_else(|p| p.into_inner());
                    continue;
                }
                // Clipping/argument errors precede the ownership gate. Never
                // take the writer mutex while holding the activity mutex.
                drop(state);
                validate()?;
                if activity.data_admission()? {
                    let status = activity.acquire_managed_owner();
                    if status < 0 {
                        return Err(status);
                    }
                }
                state = activity.lock();
                continue;
            }
            if state.recovering || state.admitted_submission.checked_add(1) != Some(self.sequence) {
                state = activity
                    .drained
                    .wait(state)
                    .unwrap_or_else(|p| p.into_inner());
                continue;
            }
            if state.recovery_error != 0 {
                break Err(state.recovery_error);
            }
            let Some(ticket) = state.next_write.checked_add(1) else {
                break Err(-libc::EOVERFLOW);
            };
            let Some(serial) = state.serial_inflight.checked_add(1) else {
                break Err(-libc::EOVERFLOW);
            };
            state.next_write = ticket;
            state.serial_inflight = serial;
            state.admitted_submission = self.sequence;
            advance_cancelled_submissions(&mut state);
            activity.drained.notify_all();
            #[cfg(feature = "experimental-aio")]
            crate::serial_worker::wake();
            break Ok(ticket);
        };
        drop(state);
        self.ticket = Some(ticket?);
        Ok(WriteActivityPermit { submission: self })
    }

    /// Admit a DATA write that executes without waiting for earlier writes
    /// (adr 0532: pipelined writes). Only the steady state qualifies: no
    /// close, recovery, recovery error or selected snapshot, every earlier
    /// submission admitted, no serial write in flight and prepared ownership
    /// (no managed acquisition pending). Otherwise the submission comes back
    /// unchanged for the serial path. Never waits. The caller holds the
    /// writer mutex (writer before activity, never the reverse) and submits
    /// before releasing it, so pipelined writes reach RADOS in ticket order;
    /// a later serial write waits for them through its turn, and recovery
    /// drains them through its write fence.
    #[cfg(feature = "experimental-aio")]
    pub(crate) fn admit_pipelined(mut self) -> Result<WriteActivityPermit, Self> {
        let activity = Arc::clone(&self.pin.activity);
        let mut state = activity.lock();
        let ready = self.pipeline_ready(&state);
        let Some(ticket) = state.next_write.checked_add(1).filter(|_| ready) else {
            drop(state);
            return Err(self);
        };
        state.next_write = ticket;
        state.admitted_submission = self.sequence;
        advance_cancelled_submissions(&mut state);
        activity.drained.notify_all();
        crate::serial_worker::wake();
        drop(state);
        self.ticket = Some(ticket);
        self.pipelined = true;
        Ok(WriteActivityPermit { submission: self })
    }

    /// Whether [`Self::admit_pipelined`] would admit now. Checked before the
    /// caller takes the writer mutex, so a write that must take the serial
    /// path does not block its submitting thread behind a serial operation
    /// that holds that mutex.
    #[cfg(feature = "experimental-aio")]
    pub(crate) fn may_pipeline(&self) -> bool {
        self.pipeline_ready(&self.pin.activity.lock())
    }

    /// Whether the client cache admitted this write for early
    /// acknowledgement (its commit may follow the application's completion).
    #[cfg(feature = "experimental-aio")]
    pub(crate) fn early_ack(&self) -> bool {
        self.flight.is_some_and(|flight| flight.early())
    }

    /// Wait until this DATA write could pipeline: every earlier submission
    /// admitted and no serial write in flight. Returns false at once when
    /// waiting cannot make it ready (close, recovery, recovery error,
    /// selected snapshot, ownership not prepared); the serial path then
    /// handles the write. Only earlier tickets are waited for: no later
    /// submission is admitted before this one, so the wait always ends.
    #[cfg(feature = "experimental-aio")]
    pub(crate) fn await_pipeline_turn(&self) -> bool {
        let activity = &self.pin.activity;
        let mut state = activity.lock();
        loop {
            if !self.data
                || self.held
                || state.closing
                || state.snapshot_selected
                || state.recovering
                || state.recovery_error != 0
                || activity.data_admission() != Ok(false)
            {
                return false;
            }
            if self.pipeline_ready(&state) {
                return true;
            }
            state = activity
                .drained
                .wait(state)
                .unwrap_or_else(|p| p.into_inner());
        }
    }

    #[cfg(feature = "experimental-aio")]
    fn pipeline_ready(&self, state: &ActivityState) -> bool {
        self.data
            && !self.held
            && !state.closing
            && !state.snapshot_selected
            && !state.recovering
            && state.recovery_error == 0
            && state.serial_inflight == 0
            && state.admitted_submission.checked_add(1) == Some(self.sequence)
            && self.pin.activity.data_admission() == Ok(false)
    }
}

#[cfg(feature = "experimental-write")]
fn advance_cancelled_submissions(state: &mut ActivityState) {
    while let Some(next) = state.admitted_submission.checked_add(1) {
        if !state.cancelled_submissions.remove(&next) {
            break;
        }
        state.admitted_submission = next;
    }
}

#[cfg(feature = "experimental-write")]
impl Drop for WriteSubmission {
    fn drop(&mut self) {
        let activity = &self.pin.activity;
        let mut state = activity.lock();
        if let Some(flight) = self.flight {
            state.write_around.finish(flight);
        }
        if self.failure != 0 {
            // Recorded before this submission counts as completed, so the
            // flush it gates observes the error when it wakes.
            if state.early_failure.is_none() {
                state.early_failure = Some((self.sequence, self.failure));
            } else {
                diag!(
                    "WARNING RBD early-acknowledged write failed ({}) while an earlier failure is still pending",
                    self.failure
                );
            }
        }
        if self.data {
            state.pending_data = state
                .pending_data
                .checked_sub(1)
                .expect("DATA submission underflow");
        }
        if let Some(ticket) = self.ticket {
            if !self.pipelined {
                state.serial_inflight = state
                    .serial_inflight
                    .checked_sub(1)
                    .expect("serial write underflow");
            }
            if state.completed_write.checked_add(1) == Some(ticket) {
                state.completed_write = ticket;
                while let Some(next) = state.completed_write.checked_add(1) {
                    if !state.completed_out_of_order.remove(&next) {
                        break;
                    }
                    state.completed_write = next;
                }
            } else {
                state.completed_out_of_order.insert(ticket);
            }
        } else {
            state.cancelled_submissions.insert(self.sequence);
            advance_cancelled_submissions(&mut state);
        }
        if state.completed_submission.checked_add(1) == Some(self.sequence) {
            state.completed_submission = self.sequence;
            while let Some(next) = state.completed_submission.checked_add(1) {
                if !state.completed_submissions_out_of_order.remove(&next) {
                    break;
                }
                state.completed_submission = next;
            }
        } else {
            state
                .completed_submissions_out_of_order
                .insert(self.sequence);
        }
        if self.block_owner_acquisition {
            state.owner_acquisition_blocks.remove(&self.sequence);
        }
        let wake_recovery =
            self.data && state.pending_data == 0 && state.closing && !state.close_committed;
        activity.drained.notify_all();
        #[cfg(feature = "experimental-aio")]
        crate::serial_worker::wake();
        drop(state);
        if wake_recovery {
            activity.wake_writer_recovery();
        }
    }
}

#[cfg(feature = "experimental-aio")]
impl Drop for CallbackPermit {
    fn drop(&mut self) {
        let activity = &self.0;
        let owner = {
            let mut state = activity.lock();
            if let Some(remaining) = state.pending_callbacks.checked_sub(1) {
                state.pending_callbacks = remaining;
            }
            if state.pending_callbacks == 0 {
                state.deferred_owner.take()
            } else {
                None
            }
        };
        activity.drained.notify_all();
        if let Some(owner) = owner {
            // The image outlived its close until the last callback returned.
            owner.release();
        }
    }
}

impl Drop for ReadPermit {
    fn drop(&mut self) {
        self.end_operation();
    }
}

impl ReadPermit {
    /// End this operation's hold on the image.
    ///
    /// A close waits for the operations, not for the user callbacks. An
    /// operation that finishes before its callback must not keep the close
    /// waiting for the callback that runs inside it.
    fn end_operation(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        let activity = &self.activity;
        let mut state = activity.lock();
        if let Some(remaining) = state.pending.checked_sub(1) {
            state.pending = remaining;
        }
        #[cfg(feature = "experimental-write")]
        if let Some(generation) = self.read_generation
            && state.read_generations.complete(generation)
        {
            // A load prefix may drain while later operations remain pending.
            activity.drained.notify_all();
        }
        if state.pending == 0 {
            activity.drained.notify_all();
        }
    }

    /// End this operation before its user callback runs.
    #[cfg(feature = "experimental-aio")]
    pub(crate) fn release(&mut self) {
        self.end_operation();
    }

    #[cfg(feature = "experimental-aio")]
    pub(crate) fn retain(&self) -> Result<Self, c_int> {
        let activity = &self.activity;
        let mut state = activity.lock();
        let pending = state.pending.checked_add(1).ok_or(-libc::EOVERFLOW)?;
        #[cfg(feature = "experimental-write")]
        let read_generation = self.read_generation.map(|generation| {
            if self.released {
                state.read_generations.current
            } else {
                generation
            }
        });
        #[cfg(feature = "experimental-write")]
        if let Some(generation) = read_generation {
            state.read_generations.reserve(generation)?;
        }
        state.pending = pending;
        Ok(Self {
            activity: Arc::clone(activity),
            released: false,
            #[cfg(feature = "experimental-write")]
            read_generation,
        })
    }
}

/// One opened parent layer of a clone chain, retained with its own DATA ioctx
/// and crypto slot.
pub(crate) struct ParentLayer {
    pub(crate) contexts: RadosContextPair,
    pub(crate) layout: ImageLayout,
    pub(crate) pool: i64,
    pub(crate) namespace: Vec<u8>,
    pub(crate) image_id: Vec<u8>,
    pub(crate) snapshot_id: u64,
    pub(crate) head_size: u64,
    pub(crate) features: u64,
    pub(crate) has_parent: bool,
    pub(crate) crypto: Arc<arc_swap::ArcSwapOption<rustyrbd::luks::Cryptor>>,
    pub(crate) parent_overlap: u64,
    /// The migration source of a live destination layer at this snapshot; it
    /// replaces the layer's own header parent and ends the observed chain.
    #[cfg(feature = "experimental-write")]
    pub(crate) migration_source: Option<Box<crate::migration_api::ImportView>>,
}

impl ParentLayer {
    /// The layer as one step of the shared synchronous parent reader.
    pub(crate) fn data_layer(&self) -> crate::parent_read::ParentDataLayer<'_> {
        let crypto = self.crypto.load_full();
        crate::parent_read::ParentDataLayer {
            contexts: &self.contexts,
            layout: &self.layout,
            next_overlap: crate::parent_read::data_area_overlap(
                self.parent_overlap,
                crypto.as_deref(),
            ),
            crypto,
            #[cfg(feature = "experimental-write")]
            migration_source: self
                .migration_source
                .as_deref()
                .map(|view| view as &dyn crate::parent_read::MigrationSource),
        }
    }
}

/// The view cached in `slot` for `epoch`, or a view built by `build` and
/// cached unless `slot` already holds a newer epoch. The slot mutex is held
/// across the build, so concurrent readers of one epoch build it once.
#[cfg(all(feature = "experimental-aio", feature = "experimental-write"))]
fn cached_view<T>(
    slot: &Mutex<(u64, Option<Arc<T>>)>,
    epoch: u64,
    build: impl FnOnce() -> Result<Arc<T>, c_int>,
) -> Result<Arc<T>, c_int> {
    let mut cached = slot.lock().unwrap_or_else(|p| p.into_inner());
    if cached.0 == epoch
        && let Some(view) = &cached.1
    {
        return Ok(Arc::clone(view));
    }
    let view = build()?;
    if epoch >= cached.0 {
        *cached = (epoch, Some(Arc::clone(&view)));
    }
    Ok(view)
}

fn share_parent_cryptors(source: &[ParentLayer], destination: &mut [ParentLayer]) {
    for parent in destination {
        if let Some(old) = source.iter().find(|old| {
            old.pool == parent.pool
                && old.namespace == parent.namespace
                && old.image_id == parent.image_id
        }) {
            parent.crypto = Arc::clone(&old.crypto);
        }
    }
}

impl std::fmt::Debug for ParentLayer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParentLayer")
            .field("layout", &self.layout)
            .field("pool", &self.pool)
            .field("namespace", &self.namespace)
            .field("image_id", &self.image_id)
            .field("snapshot_id", &self.snapshot_id)
            .field("head_size", &self.head_size)
            .field("features", &self.features)
            .field("has_parent", &self.has_parent)
            .field("parent_overlap", &self.parent_overlap)
            .finish_non_exhaustive()
    }
}

/// Private publication contexts move to one member worker; shared callback
/// state already has its own synchronization. The image stays alive until
/// all member completions and their publications have finished.
#[cfg(feature = "experimental-write")]
struct OwnedUpdatePublisher {
    contexts: RadosContextPair,
    image_id: Vec<u8>,
    updates: Option<Arc<ImageUpdates>>,
}
// Each context is exclusively owned by its receiving thread; no ioctx mutable
// configuration or borrowed image fields are shared with another worker.
#[cfg(feature = "experimental-write")]
unsafe impl Send for OwnedUpdatePublisher {}

#[cfg(feature = "experimental-write")]
fn publish_committed_update(
    updates: Option<&Arc<ImageUpdates>>,
    contexts: &RadosContextPair,
    image_id: &[u8],
) -> c_int {
    let local = updates.map_or(0, ImageUpdates::publish_update);
    let remote = contexts.notify_committed_image_update(image_id);
    if remote == 0 { local } else { remote }
}

#[cfg(feature = "experimental-write")]
fn publish_committed_update_object(
    updates: Option<&Arc<ImageUpdates>>,
    contexts: &RadosContextPair,
    object: &std::ffi::CStr,
) -> c_int {
    let local = updates.map_or(0, ImageUpdates::publish_update);
    let remote = contexts.notify_committed_image_object(object);
    if remote == 0 { local } else { remote }
}

#[cfg(feature = "experimental-write")]
fn publish_accepted_data_update(
    updates: Option<&Arc<ImageUpdates>>,
    contexts: &RadosContextPair,
    image_id: &[u8],
) -> c_int {
    let local = updates.map_or(0, ImageUpdates::publish_accepted_update);
    let remote = contexts.notify_committed_image_update(image_id);
    if remote == 0 { local } else { remote }
}

/// A forwarded administrative result that loses owner authority: the
/// requester reselects the owner and retries the operation.
///
/// The request deadline completes with the pinned Linux wire value
/// [`rustyrbd::ADMIN_REQUEST_TIMED_OUT`], which is not the host's `ETIMEDOUT`
/// outside Linux; both spellings reselect. A provider aggregate timeout
/// (`-ETIMEDOUT`) is the same restart cause.
#[cfg(feature = "experimental-write")]
pub(crate) fn forwarded_result_reselects(status: c_int) -> bool {
    status == -crate::ERESTART
        || status == -libc::ETIMEDOUT
        || status == rustyrbd::ADMIN_REQUEST_TIMED_OUT
}

/// Outcome of one forwarded administrative request.
#[cfg(feature = "experimental-write")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ForwardedAdmin {
    /// The request ended with this status (success, failure, or a result
    /// that [`forwarded_result_reselects`]).
    Settled(c_int),
    /// The owner's `-EOPNOTSUPP` acknowledgement itself settled the request:
    /// the owner does not execute this operation and the requester acquires
    /// the lock instead. A completion that won the acknowledgement race is
    /// an ordinary [`ForwardedAdmin::Settled`] result.
    OwnerRefused,
}

#[cfg(feature = "experimental-write")]
impl ForwardedAdmin {
    /// The errno-style status of the request; a refusal is `-EOPNOTSUPP`.
    pub(crate) fn status(self) -> c_int {
        match self {
            Self::Settled(status) => status,
            Self::OwnerRefused => -libc::EOPNOTSUPP,
        }
    }
}

/// Lazily reserved request sequence: allocated once per public invoke and
/// reused on every reselect attempt.
#[cfg(feature = "experimental-write")]
#[derive(Default)]
pub(crate) struct AdminSequence(Option<u64>);

#[cfg(feature = "experimental-write")]
impl AdminSequence {
    pub(crate) fn get(&mut self) -> Result<u64, c_int> {
        if let Some(sequence) = self.0 {
            return Ok(sequence);
        }
        let sequence = rustyrbd::AdminRequests::allocate_sequence().map_err(admin_request_error)?;
        self.0 = Some(sequence);
        Ok(sequence)
    }
}

/// Local-commit result of one attempt of [`drive_forwardable_admin`].
#[cfg(feature = "experimental-write")]
pub(crate) enum AdminLocal {
    /// The operation ended locally with this status.
    Settled(c_int),
    /// Owner authority changed mid-commit: run the attempt again.
    Restart,
}

/// Operation identity shared by local execution and owner forwarding.
#[cfg(feature = "experimental-write")]
pub(crate) struct AdminForwardSpec<'a> {
    /// The wire request. `None` for an operation without one: a peer that
    /// owns the lock then answers -EOPNOTSUPP instead of receiving a
    /// forwarded request (spec section 11, `check_object_map`).
    pub(crate) operation: Option<&'a rustyrbd::AdminOperation<'a>>,
    pub(crate) label: &'a str,
    /// The format-1 admission row of this entry point
    /// (`HeadSource::admin_admission`).
    pub(crate) admission: AdminOp,
    /// Forward only when the refreshed image feature mask intersects this
    /// value. Zero means the operation always uses the owner route.
    pub(crate) forward_if_features: u64,
    /// The local owner acquisition loads the map for a rebuild.
    pub(crate) rebuild: bool,
    /// The operation is a JOURNALING feature-disable: it installs the
    /// "disabled" journal policy (spec "mirror stage" step 1) around each of
    /// its owner acquisitions, so a corrupt journal slated for removal is
    /// not opened or replayed. Its `reserve` must be
    /// [`ImageActivity::reserve_write_blocking_owner_acquisition`]: the block
    /// and the serial turn are held to the end, so no later image write
    /// acquires or runs unjournaled in between and writes resume after the
    /// committed feature change.
    pub(crate) disabled_journal_policy: bool,
}

/// Per-attempt route of one [`drive_forwardable_admin`] call.
#[cfg(feature = "experimental-write")]
enum AdminRoute<'a> {
    /// This handle holds or can take the managed exclusive lock.
    Local,
    /// A peer owns the lock and the operation has a wire request.
    Forward(&'a rustyrbd::AdminOperation<'a>),
}

/// Drive one administrative operation that either commits locally (this
/// handle holds or can take the managed exclusive lock) or is forwarded to
/// the peer that owns it. Owns the serial write turn, the per-attempt
/// admission and local-versus-forward choice, owner reselection on
/// `-ERESTART`/`-ETIMEDOUT`, and the lock takeover after an owner refusal.
/// `admit` validates under the writer lock (`-ERESTART` reruns the attempt);
/// `commit_local` performs the local commit; `forwarding` is the wire form
/// (`None`: local only, a peer-owned image is -EOPNOTSUPP).
#[cfg(feature = "experimental-write")]
pub(crate) fn drive_forwardable_admin(
    handle: &ImageHandle,
    reserve: impl Fn(&Arc<ImageActivity>) -> Result<WriteActivityPermit, c_int>,
    mut admit: impl FnMut(&mut FlatImageWriter) -> Result<(), c_int>,
    mut prepare: impl FnMut() -> Result<(), c_int>,
    forwarding: AdminForwardSpec<'_>,
    mut progress: impl FnMut(u64, u64),
    mut commit_local: impl FnMut(&Arc<Mutex<FlatImageWriter>>, &WriteActivityPermit) -> AdminLocal,
) -> c_int {
    let turn = match reserve(&handle.activity) {
        Ok(turn) => turn,
        Err(status) => return status,
    };
    turn.wait_turn();
    // The one format-1 admission: the entry's own operation selects its
    // addendum row (`HeadSource::admin_admission`), so the implemented rows
    // are admitted and the rest keep their table answer.
    let writer = match handle.admin_writer(forwarding.admission) {
        Ok(writer) => writer,
        Err(status) => return status,
    };
    let mut sequence = AdminSequence::default();
    loop {
        if handle.activity.operations_closing() {
            return -crate::ERESTART;
        }
        let route = {
            let mut writer = writer.lock().unwrap_or_else(|p| p.into_inner());
            if let Err(status) = admit(&mut writer) {
                if status == -crate::ERESTART {
                    continue;
                }
                return status;
            }
            let route_enabled = if forwarding.forward_if_features == 0 {
                true
            } else {
                match writer.current() {
                    Ok((head, _)) => head.header().features & forwarding.forward_if_features != 0,
                    Err(status) => return status,
                }
            };
            if route_enabled && writer.has_exclusive_lock_feature() {
                let _policy = writer.disabled_journal_policy(forwarding.disabled_journal_policy);
                match writer.try_acquire_managed_owner_for(forwarding.rebuild) {
                    Ok(()) => AdminRoute::Local,
                    Err(error) if error.waits_for_peer() => match forwarding.operation {
                        Some(operation) => AdminRoute::Forward(operation),
                        None => return -libc::EOPNOTSUPP,
                    },
                    Err(error) if error.status() == -crate::ERESTART => continue,
                    Err(error) => return error.status(),
                }
            } else {
                AdminRoute::Local
            }
        };
        if let Err(status) = prepare() {
            return status;
        }
        let operation = match route {
            AdminRoute::Local => match commit_local(writer, &turn) {
                AdminLocal::Restart => continue,
                AdminLocal::Settled(status) => return status,
            },
            AdminRoute::Forward(operation) => operation,
        };
        let sequence = match sequence.get() {
            Ok(sequence) => sequence,
            Err(status) => return status,
        };
        let resources = writer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .admin_forwarding_resources();
        match forward_admin_request(
            resources,
            sequence,
            operation.clone(),
            forwarding.label,
            &mut progress,
        ) {
            ForwardedAdmin::OwnerRefused => {
                // The owner does not execute this operation: acquire the lock
                // here. Recovery waits for the submitted write prefix before
                // our ticket, which stays active so no later write passes.
                let acquired = turn.progress(|| {
                    let _policy = writer
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .disabled_journal_policy(forwarding.disabled_journal_policy);
                    handle.activity.acquire_managed_owner()
                });
                if acquired < 0 {
                    return acquired;
                }
            }
            ForwardedAdmin::Settled(status) if forwarded_result_reselects(status) => {}
            ForwardedAdmin::Settled(status) => {
                writer
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .publish_forwarded_admin_result();
                return status;
            }
        }
    }
}

/// Send one administrative request to the current lock owner and wait for
/// its result, reporting progress events. `sequence` is reserved once per
/// public invoke and reused on every reselect attempt. A request timeout
/// prints the loud `WARNING TIMEOUT` line naming `label`. `resources` come
/// from [`FlatImageWriter::admin_forwarding_resources`], taken under a short
/// writer lock that is not held while waiting for the owner.
#[cfg(feature = "experimental-write")]
pub(crate) fn forward_admin_request(
    resources: Result<crate::flat_writer::AdminForwardingResources, c_int>,
    sequence: u64,
    operation: rustyrbd::AdminOperation<'_>,
    label: &str,
    progress: impl FnMut(u64, u64),
) -> ForwardedAdmin {
    match resources {
        Ok((requests, transport, timeout, image_id)) => forward_admin_request_with(
            (
                &requests,
                |payload: &[u8]| transport.submit(payload),
                timeout,
                &image_id,
            ),
            sequence,
            operation,
            label,
            progress,
        ),
        Err(status) => ForwardedAdmin::Settled(status),
    }
}

/// [`forward_admin_request`] over an explicit owner submission:
/// `(requests, submit, timeout, image_id)`.
#[cfg(feature = "experimental-write")]
fn forward_admin_request_with<S: FnOnce(&[u8]) -> c_int>(
    (requests, submit, timeout, image_id): (
        &rustyrbd::AdminRequests,
        S,
        std::time::Duration,
        &[u8],
    ),
    sequence: u64,
    operation: rustyrbd::AdminOperation<'_>,
    label: &str,
    mut progress: impl FnMut(u64, u64),
) -> ForwardedAdmin {
    let settled = ForwardedAdmin::Settled;
    let request = match requests.register(sequence, std::time::Instant::now(), timeout) {
        Ok(request) => request,
        Err(error) => return settled(admin_request_error(error)),
    };
    let payload = match rustyrbd::encode_admin_notify(&rustyrbd::AdminNotify::Request {
        id: request.id(),
        operation,
    }) {
        Ok(payload) => payload,
        Err(_) => {
            requests.complete(request.id(), -libc::EINVAL);
            return settled(request.result().unwrap_or(-libc::EINVAL));
        }
    };
    let accepted = submit(&payload);
    let acceptance_settled = requests.acceptance(request.id(), accepted);
    if accepted != 0 {
        return if accepted == -libc::EOPNOTSUPP && acceptance_settled {
            ForwardedAdmin::OwnerRefused
        } else {
            settled(request.result().unwrap_or(accepted))
        };
    }
    loop {
        requests.expire(std::time::Instant::now());
        if let Some(result) = request.result() {
            if result == rustyrbd::ADMIN_REQUEST_TIMED_OUT {
                diag!(
                    "WARNING TIMEOUT RBD {label} exceeded {}s (image_id={:?})",
                    timeout.as_secs_f64(),
                    image_id
                );
            }
            return settled(result);
        }
        match request.wait_event(
            request
                .deadline()
                .saturating_duration_since(std::time::Instant::now()),
        ) {
            rustyrbd::AdminRequestEvent::Progress { offset, total } => progress(offset, total),
            rustyrbd::AdminRequestEvent::Complete(result) => return settled(result),
            rustyrbd::AdminRequestEvent::WaitElapsed => {
                requests.expire(std::time::Instant::now());
            }
        }
    }
}

/// Map an administrative request registration failure to its public errno.
#[cfg(feature = "experimental-write")]
pub(crate) fn admin_request_error(error: rustyrbd::AdminRequestError) -> c_int {
    match error {
        rustyrbd::AdminRequestError::Closed => -libc::ESHUTDOWN,
        rustyrbd::AdminRequestError::Duplicate | rustyrbd::AdminRequestError::InvalidSequence => {
            -libc::EINVAL
        }
        rustyrbd::AdminRequestError::SequenceExhausted
        | rustyrbd::AdminRequestError::ClockOverflow => -libc::EOVERFLOW,
    }
}

#[cfg(feature = "experimental-write")]
impl OwnedUpdatePublisher {
    fn publish(&self) -> c_int {
        publish_committed_update(self.updates.as_ref(), &self.contexts, &self.image_id)
    }
}

#[derive(Debug)]
pub(crate) struct ImageHandle {
    // Keep both owned ioctxs and their provider library alive until close.
    _contexts: RadosContextPair,
    observed: ImageHeadObservation,
    image_name: Vec<u8>,
    /// A format-1 image: the header object is `<name>.rbd`, `rbd_get_id`
    /// refuses, and every getter/snapshot query serves from the stored legacy
    /// snapshot list instead of v2 class calls.
    #[cfg(feature = "experimental-open")]
    old_format: bool,
    timestamps: rustyrbd::ImageTimestamps,
    selected_snapshot: Option<SnapshotObservation>,
    /// USER snapshots of a format-1 image, in ascending ID order. `None` for a
    /// format-2 handle.
    #[cfg(feature = "experimental-open")]
    legacy_snapshots: Option<Vec<SnapshotInfo>>,
    layout: ImageLayout,
    parent_overlap: u64,
    parents: Vec<ParentLayer>,
    /// AES-XTS state belongs to this public image handle across HEAD and
    /// snapshot views. `ArcSwapOption` publishes validated cryptors without a
    /// read-path lock and lets formatting replace the installed state.
    pub(crate) read_only_cryptor: Arc<arc_swap::ArcSwapOption<rustyrbd::luks::Cryptor>>,
    selected_view: Mutex<Option<Arc<ImageHandle>>>,
    #[cfg(feature = "experimental-open")]
    head_view: Mutex<(u64, Option<Arc<ImageHandle>>)>,
    #[cfg(feature = "experimental-open")]
    selected_generation: std::sync::atomic::AtomicU64,
    #[cfg(feature = "experimental-open")]
    open_kind: ImageOpenKind,
    #[cfg(feature = "experimental-open")]
    updates: Option<Arc<ImageUpdates>>,
    #[cfg(feature = "experimental-open")]
    update_watch: Option<Arc<UpdateWatch>>,
    #[cfg(feature = "experimental-open")]
    pub(crate) event_socket: Arc<quiesce::ImageEvents>,
    #[cfg(feature = "experimental-open")]
    quiesce_watchers: Arc<crate::rados_context::QuiesceWatchers>,
    #[cfg(feature = "experimental-write")]
    writer: Option<Arc<Mutex<FlatImageWriter>>>,
    /// Published read admission of the writable head: an AIO read reuses it
    /// while it is current, so the submitting thread does not take the writer
    /// mutex that whole serial operations hold.
    #[cfg(all(feature = "experimental-aio", feature = "experimental-write"))]
    pub(crate) read_admission: Option<Arc<crate::flat_writer::ReadAdmissionStore>>,
    #[cfg(feature = "experimental-write")]
    pub(crate) native_import_view: Option<Box<crate::migration_api::ImportView>>,
    /// Crypto slots of the migration source chain, shared by every view of
    /// this handle (a selected destination snapshot included).
    #[cfg(feature = "experimental-write")]
    pub(crate) native_source_chain: Option<std::sync::Arc<crate::migration_api::NativeSourceChain>>,
    pub(crate) activity: Arc<ImageActivity>,
    /// Callback strand of this open image, cached for the operation path.
    #[cfg(feature = "experimental-aio")]
    pub(crate) strand: crate::aio_completion::ImageStrand,
}

impl ImageHandle {
    /// Attach a writable writer together with its published read admission
    /// (the AIO read path reads it without the writer mutex).
    #[cfg(feature = "experimental-write")]
    pub(crate) fn attach_writer(&mut self, writer: FlatImageWriter) {
        #[cfg(feature = "experimental-aio")]
        {
            self.read_admission = Some(writer.read_admission());
        }
        self.writer = Some(Arc::new(Mutex::new(writer)));
    }

    fn current_image_name(&self) -> Vec<u8> {
        #[cfg(feature = "experimental-write")]
        if let Some(writer) = &self.writer {
            let writer = writer.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(name) = writer.renamed_image_name() {
                return name.to_vec();
            }
        }
        self.image_name.clone()
    }

    /// Whether this handle is a format-1 image.
    #[cfg(feature = "experimental-open")]
    pub(crate) fn is_legacy(&self) -> bool {
        self.old_format
    }

    /// The head source of this handle's header: `Legacy` for a format-1 image,
    /// `V2` otherwise. The one format decision of an entry point that must
    /// address the header object of an arbitrary handle (copy, deep copy).
    #[cfg(feature = "experimental-open")]
    pub(crate) fn head_source(&self) -> crate::rados_context::HeadSource {
        if self.old_format {
            crate::rados_context::HeadSource::Legacy
        } else {
            crate::rados_context::HeadSource::V2
        }
    }

    /// The header/lock/watch object name: `<name>.rbd` for format 1,
    /// `rbd_header.<id>` for format 2.
    #[cfg(feature = "experimental-open")]
    pub(crate) fn header_object_name(&self) -> Result<std::ffi::CString, c_int> {
        if self.old_format {
            let mut bytes = self.image_name.clone();
            bytes.extend_from_slice(b".rbd");
            std::ffi::CString::new(bytes).map_err(|_| -libc::EINVAL)
        } else {
            head_object_name(&self.observed.image_id)
        }
    }

    /// The stored USER snapshots of a format-1 handle, or `None`.
    #[cfg(feature = "experimental-open")]
    pub(crate) fn legacy_snapshots(&self) -> Option<&[SnapshotInfo]> {
        self.legacy_snapshots.as_deref()
    }
    #[cfg(all(
        test,
        target_os = "linux",
        feature = "experimental-open",
        feature = "experimental-write"
    ))]
    pub(crate) fn publish_test_update(&self) -> c_int {
        self.updates
            .as_ref()
            .map_or(-libc::EINVAL, |updates| updates.publish_update())
    }

    #[cfg(feature = "experimental-open")]
    fn initialize_updates(&mut self, kind: ImageOpenKind) -> Result<(), c_int> {
        self.open_kind = kind;
        let updates = ImageUpdates::new(Arc::as_ptr(&self.activity) as usize)?;
        self.quiesce_watchers = updates.quiesce_watchers();
        let activity = Arc::downgrade(&self.activity);
        updates.bind_close_check(Arc::new(move || {
            activity
                .upgrade()
                .is_none_or(|activity| activity.image_close_committed())
        }))?;
        self.updates = Some(Arc::clone(&updates));
        if self.open_kind == ImageOpenKind::Normal {
            #[cfg(feature = "experimental-write")]
            if let Some(writer) = &self.writer {
                writer
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .attach_updates(updates);
                self.activity.bind_writer_recovery(writer);
                admin::bind(self)?;
                return Ok(());
            }
            self.update_watch = Some(
                self._contexts
                    .watch_update_header(&self.observed.image_id, updates)
                    .map_err(context_errno)?,
            );
        }
        Ok(())
    }

    /// Publish only after committing and installing the writer's coherent view.
    /// Callers retain their activity permit through notification completion.
    #[cfg(feature = "experimental-write")]
    fn notify_committed_update(&self) -> c_int {
        publish_committed_update(
            self.updates.as_ref(),
            &self._contexts,
            &self.observed.image_id,
        )
    }

    /// Notify peers of a committed mutation of this handle's header object:
    /// `<name>.rbd` for format 1, `rbd_header.<id>` for format 2. A missing
    /// header or a notify timeout does not undo the commit.
    #[cfg(feature = "experimental-write")]
    fn notify_header_committed_update(&self) -> c_int {
        let object = match self.header_object_name() {
            Ok(object) => object,
            Err(status) => return status,
        };
        publish_committed_update_object(self.updates.as_ref(), &self._contexts, &object)
    }

    #[cfg(feature = "experimental-write")]
    fn notify_accepted_data_update(&self) -> c_int {
        publish_accepted_data_update(
            self.updates.as_ref(),
            &self._contexts,
            &self.observed.image_id,
        )
    }

    #[cfg(feature = "experimental-write")]
    fn owned_update_publisher(&self) -> Result<OwnedUpdatePublisher, c_int> {
        Ok(OwnedUpdatePublisher {
            contexts: self
                ._contexts
                .duplicate_metadata_pair()
                .map_err(context_errno)?,
            image_id: self.observed.image_id.clone(),
            updates: self.updates.clone(),
        })
    }

    fn shutdown(&mut self) -> c_int {
        #[cfg(feature = "experimental-write")]
        // Internal group/member and failed-open handles use this destructor
        // too. They need the same accepted-work fence as public rbd_close.
        self.activity.close_and_wait_operations();
        let mut status = 0;
        #[cfg(feature = "experimental-open")]
        if let Some(updates) = self.updates.take() {
            status = updates.close();
        }
        #[cfg(feature = "experimental-write")]
        if let Some(writer) = self.writer.take() {
            let result = match Arc::try_unwrap(writer) {
                Ok(writer) => writer
                    .into_inner()
                    .unwrap_or_else(|p| p.into_inner())
                    .close(),
                Err(_) => -libc::EBUSY,
            };
            if status == 0 {
                status = result;
            }
        }
        #[cfg(feature = "experimental-open")]
        if let Some(watch) = self.update_watch.take() {
            let result = watch.close();
            if status == 0 {
                status = result;
            }
        }
        status
    }

    pub(crate) fn selected_view(&self) -> Option<Arc<Self>> {
        self.selected_view
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }

    /// Refresh a selected scalar view after metadata invalidation. Replace
    /// only the captured selection; a concurrent snapshot switch wins.
    #[cfg(feature = "experimental-open")]
    fn selected_scalar_view(&self) -> Result<Option<Arc<Self>>, c_int> {
        use std::sync::atomic::Ordering;
        loop {
            let (selected, selected_generation) = {
                let current = self.selected_view.lock().unwrap_or_else(|p| p.into_inner());
                let Some(selected) = current.as_ref() else {
                    return Ok(None);
                };
                (
                    Arc::clone(selected),
                    self.selected_generation.load(Ordering::Acquire),
                )
            };
            let generation = self
                .updates
                .as_ref()
                .map_or(0, |updates| updates.generation());
            if generation == u64::MAX {
                return Err(-libc::EOVERFLOW);
            }
            if selected_generation == generation {
                return Ok(Some(selected));
            }
            let contexts = selected
                ._contexts
                .duplicate_metadata_pair()
                .map_err(context_errno)?;
            let id = selected
                .selected_snapshot
                .as_ref()
                .ok_or(-libc::EIO)?
                .info()
                .id;
            let mut refreshed = snap_select::open_read_only_by_snapshot_id(
                contexts,
                &selected.observed.image_id,
                id,
            )?;
            #[cfg(feature = "experimental-write")]
            {
                let view = crate::migration_api::native_import_view_for_destination_snapshot(
                    refreshed.contexts(),
                    &refreshed.observed.image_id,
                    refreshed.observed.head.header().features,
                    id,
                    self.native_source_chain.clone(),
                )?;
                refreshed.set_native_import_view(view);
            }
            refreshed.read_only_cryptor = Arc::clone(&self.read_only_cryptor);
            for new_parent in &mut refreshed.parents {
                if let Some(old_parent) = selected.parents.iter().find(|old_parent| {
                    old_parent.pool == new_parent.pool
                        && old_parent.namespace == new_parent.namespace
                        && old_parent.image_id == new_parent.image_id
                }) {
                    new_parent.crypto = Arc::clone(&old_parent.crypto);
                }
            }
            if self
                .updates
                .as_ref()
                .is_some_and(|updates| updates.generation() != generation)
            {
                continue;
            }
            let mut current = self.selected_view.lock().unwrap_or_else(|p| p.into_inner());
            if current
                .as_ref()
                .is_some_and(|value| Arc::ptr_eq(value, &selected))
            {
                let refreshed = Arc::<Self>::from(refreshed);
                *current = Some(Arc::clone(&refreshed));
                self.selected_generation
                    .store(generation, Ordering::Release);
                return Ok(Some(refreshed));
            }
        }
    }

    /// Capture a coherent immutable read view for the delivered metadata epoch.
    /// The normal writer owns its own refresh; direct reads share this cache.
    /// Holding the cache mutex joins concurrent refreshes. Header class reads
    /// cannot invoke local user callbacks and do not wait for notification ACKs.
    #[cfg(feature = "experimental-open")]
    fn current_read_view(&self) -> Result<Option<Arc<Self>>, c_int> {
        if let Some(selected) = self.selected_scalar_view()? {
            return Ok(Some(selected));
        }
        // A format-1 handle has no v2 head-refresh cache; scalar getters use
        // this handle's already-observed head directly.
        #[cfg(feature = "experimental-open")]
        if self.old_format {
            return Ok(None);
        }
        #[cfg(feature = "experimental-write")]
        if self.writer.is_some() {
            return Ok(None);
        }
        let Some(updates) = &self.updates else {
            return Ok(None);
        };
        let mut cached = self.head_view.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            let generation = updates.generation();
            if cached.0 == generation {
                return Ok(cached.1.clone());
            }
            let current = self.open_head_view()?;
            if updates.generation() != generation {
                continue;
            }
            let current = Arc::<Self>::from(current);
            *cached = (generation, Some(Arc::clone(&current)));
            return Ok(Some(current));
        }
    }

    /// Observe a fresh HEAD view of this image: head, parent chain, native
    /// import view, sharing this handle's crypto slots. Explicit HEAD: a
    /// concurrent snapshot selection cannot redirect it.
    #[cfg(feature = "experimental-open")]
    fn open_head_view(&self) -> Result<Box<Self>, c_int> {
        let contexts = self
            ._contexts
            .duplicate_metadata_pair()
            .map_err(context_errno)?;
        let mut current = open_read_only_with_pair(contexts, &self.observed.image_id, true, None)?;
        #[cfg(feature = "experimental-write")]
        {
            let view = crate::migration_api::native_import_view_for_image(
                current.contexts(),
                &current.observed.image_id,
                current.observed.head.header().features,
                current.native_source_chain.clone(),
            )?;
            current.set_native_import_view(view);
        }
        current.read_only_cryptor = Arc::clone(&self.read_only_cryptor);
        share_parent_cryptors(&self.parents, &mut current.parents);
        Ok(current)
    }

    /// The layered HEAD read view of a writable clone handle for the writer
    /// metadata epoch `epoch` ([`FlatImageWriter::view_epoch`], read under
    /// the writer mutex after read admission). It is cached in `head_view`
    /// (unused by writable handles otherwise) and observed again only when
    /// the epoch moved, never per read.
    ///
    /// Invalidation edges, all of which advance the writer epoch before the
    /// next admission can return:
    /// - header notification or lost/replaced watch (peer resize, flatten,
    ///   parent detach, snapshot create/remove/rollback, migration, feature
    ///   change; a peer write under exclusive lock is ordered behind the lock
    ///   release, which also advances it): admission refreshes first;
    /// - a local metadata operation: it re-observes the head;
    /// - encryption load/format: child and parent cryptor installation;
    /// - close: the handle drops the cache with itself.
    ///
    /// Child data is never cached; only the parent relationship is, and the
    /// parent snapshot it reads is immutable. A view built after `epoch` was
    /// read is at least as new as the head that epoch installed; an older
    /// epoch never replaces a newer cache entry.
    #[cfg(all(feature = "experimental-aio", feature = "experimental-write"))]
    pub(crate) fn layered_head_view(&self, epoch: u64) -> Result<Arc<Self>, c_int> {
        cached_view(&self.head_view, epoch, || {
            self.open_head_view().map(Arc::<Self>::from)
        })
    }

    /// Reobserve the selected version without reusing open-time relationships.
    #[cfg(feature = "experimental-open")]
    pub(crate) fn refreshed_view(&self) -> Result<Box<Self>, c_int> {
        let selected = self.selected_view();
        let handle = selected.as_deref().unwrap_or(self);
        let contexts = handle
            .contexts()
            .duplicate_metadata_pair()
            .map_err(context_errno)?;
        let mut refreshed = match &handle.selected_snapshot {
            Some(snapshot) => snap_select::open_read_only_by_snapshot_id(
                contexts,
                &handle.observed.image_id,
                snapshot.info().id,
            ),
            // A format-1 handle's `image_id` is its name: it has no v2 ID object.
            None if handle.is_legacy() => {
                open_read_only_legacy(contexts, &handle.observed.image_id, None)
            }
            None => open_read_only_with_pair(contexts, &handle.observed.image_id, true, None),
        }?;
        #[cfg(feature = "experimental-write")]
        {
            let destination_snapshot_id = handle
                .selected_snapshot
                .as_ref()
                .map(|snapshot| snapshot.info().id);
            let view = match destination_snapshot_id {
                Some(id) => crate::migration_api::native_import_view_for_destination_snapshot(
                    refreshed.contexts(),
                    &refreshed.observed.image_id,
                    refreshed.observed.head.header().features,
                    id,
                    refreshed.native_source_chain.clone(),
                )?,
                None => crate::migration_api::native_import_view_for_image(
                    refreshed.contexts(),
                    &refreshed.observed.image_id,
                    refreshed.observed.head.header().features,
                    refreshed.native_source_chain.clone(),
                )?,
            };
            refreshed.set_native_import_view(view);
        }
        refreshed.read_only_cryptor = Arc::clone(&self.read_only_cryptor);
        share_parent_cryptors(&handle.parents, &mut refreshed.parents);
        Ok(refreshed)
    }

    /// The owned ioctx pair behind this handle.
    pub(crate) fn contexts(&self) -> &RadosContextPair {
        &self._contexts
    }

    /// The observed head (image id and header) at the handle's open version.
    #[cfg(feature = "experimental-write")]
    pub(crate) fn observed(&self) -> &ImageHeadObservation {
        &self.observed
    }

    #[cfg(feature = "experimental-write")]
    pub(crate) fn writer(&self) -> Option<&Mutex<FlatImageWriter>> {
        self.writer.as_deref()
    }

    /// The writer for an administrative mutation on this handle. Returns
    /// `-EROFS` when the handle has no writer (read-only) and the format-1
    /// admission of `op` ([`AdminOp`]) when the head is a legacy head. Every
    /// admin entry point resolves its writer through this and passes its own
    /// operation, so the format-1 decision is one table
    /// (`HeadSource::admin_admission`) and no per-call format branch exists in
    /// the entry points; the data path uses [`Self::writer`] directly and
    /// admits v1 writes.
    #[cfg(feature = "experimental-write")]
    pub(crate) fn admin_writer(&self, op: AdminOp) -> Result<&Arc<Mutex<FlatImageWriter>>, c_int> {
        let writer = self.writer.as_ref().ok_or(-libc::EROFS)?;
        writer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .admin_admission(op)?;
        Ok(writer)
    }

    /// The one image-level read-only state (image-removal-lifecycle.md
    /// "Public operations on a NON_PRIMARY handle"). A handle without a writer
    /// was opened read-only by the user, which is permanent; a writable handle
    /// reports its writer's state, recomputed on every refresh from the
    /// NON_PRIMARY bit. Every mutating entry point tests this at its stock
    /// position; the DATA path tests it inside the writer.
    #[cfg(feature = "experimental-write")]
    pub(crate) fn read_only(&self) -> bool {
        self.writer.as_ref().is_none_or(|writer| {
            writer
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .read_only()
        })
    }

    #[cfg(feature = "experimental-write")]
    pub(crate) fn selected_snapshot_id(&self) -> Option<u64> {
        self.selected_snapshot
            .as_ref()
            .map(|snapshot| snapshot.info().id)
    }

    #[cfg(feature = "experimental-write")]
    pub(crate) fn parent_overlap(&self) -> u64 {
        self.parent_overlap
    }

    /// The image's layout geometry.
    #[cfg(feature = "experimental-write")]
    pub(crate) fn layout(&self) -> &ImageLayout {
        &self.layout
    }

    /// The opened parent layers in child-to-ancestor chain order.
    #[cfg(feature = "experimental-write")]
    pub(crate) fn parent_layers(&self) -> &[ParentLayer] {
        &self.parents
    }

    /// Whether this handle has a parent (its header carries clone magic).
    #[cfg(feature = "experimental-write")]
    pub(crate) fn head_parented(&self) -> bool {
        self.observed.head.parent().is_some() || !self.parents.is_empty()
    }

    /// Crypto positions of this handle: itself, then each opened parent.
    #[cfg(feature = "experimental-write")]
    pub(crate) fn chain_positions(&self) -> usize {
        self.parents.len() + 1
    }

    /// Alias this handle's crypto slots to a shared source chain, so a chain
    /// published by one load is visible to every view of the same image.
    #[cfg(feature = "experimental-write")]
    pub(crate) fn inherit_chain(&mut self, chain: &crate::migration_api::NativeSourceChain) {
        if let Some(slot) = chain.slot(0) {
            self.read_only_cryptor = Arc::clone(slot);
        }
        for (index, parent) in self.parents.iter_mut().enumerate() {
            if let Some(slot) = chain.slot(index + 1) {
                parent.crypto = Arc::clone(slot);
            }
        }
    }

    /// Install an import view and remember its native source crypto chain.
    #[cfg(feature = "experimental-write")]
    fn set_native_import_view(&mut self, view: Option<Box<crate::migration_api::ImportView>>) {
        self.native_source_chain = view.as_deref().and_then(|view| view.chain());
        self.native_import_view = view;
    }
}

impl Drop for ImageHandle {
    fn drop(&mut self) {
        let status = self.shutdown();
        if status != 0 {
            diag!("WARNING RBD image cleanup failed ({status})");
        }
        // The strand outlives this handle while a queued callback holds it.
        #[cfg(feature = "experimental-aio")]
        crate::aio_completion::retire_image_callbacks(std::ptr::from_ref(self) as usize);
    }
}

#[cfg(feature = "experimental-open")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ImageOpenKind {
    Normal,
    UserReadOnly,
}

/// Pinned Linux LP64 layout of the public Ceph 21.2.0 image-info struct.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RbdImageInfo {
    /// Logical image size in bytes.
    pub size: u64,
    /// Size of one data object in bytes.
    pub obj_size: u64,
    /// Number of addressable data objects in the image geometry.
    pub num_objs: u64,
    /// Base-2 exponent of `obj_size`.
    pub order: c_int,
    /// Legacy fixed-size data-object prefix.
    pub block_name_prefix: [c_char; 24],
    /// Legacy parent pool identifier.
    pub parent_pool: i64,
    /// Legacy fixed-size parent image name.
    pub parent_name: [c_char; 96],
}

pub(crate) fn query_errno(error: QueryError) -> c_int {
    match error {
        QueryError::Remote(status) => status,
        QueryError::InvalidTarget
        | QueryError::InvalidImageId
        | QueryError::InvalidImageName
        | QueryError::InvalidSnapshot
        | QueryError::InvalidOutputLimit => -libc::EINVAL,
        _ => -libc::EIO,
    }
}

pub(crate) fn read_errno(error: ClassReadError) -> c_int {
    match error {
        ClassReadError::Query(error) => query_errno(error),
        ClassReadError::Remote(status) => status,
        ClassReadError::InvalidRequest => -libc::EINVAL,
        ClassReadError::Allocation => -libc::ENOMEM,
        ClassReadError::InvalidReply => -libc::EIO,
    }
}

pub(crate) fn head_errno(error: ImageHeadObserveError) -> c_int {
    match error {
        ImageHeadObserveError::Read(error) => read_errno(error),
        ImageHeadObserveError::Legacy(error) => legacy_errno(error),
        ImageHeadObserveError::Head(HeadObserveError::Read(error)) => read_errno(error),
        ImageHeadObserveError::Head(HeadObserveError::Refresh(HeadRefreshError::Query(error))) => {
            query_errno(error)
        }
        ImageHeadObserveError::Head(HeadObserveError::Refresh(HeadRefreshError::Observation(
            HeadObservationError::VersionChanged { .. },
        ))) => -libc::EAGAIN,
        ImageHeadObserveError::Head(HeadObserveError::Refresh(HeadRefreshError::Observation(
            _,
        ))) => -libc::EIO,
    }
}

/// Zero a caller-owned output array, rejecting a capacity whose byte length
/// overflows `isize::MAX` before touching the memory.
///
/// # Safety
/// `slots` is writable for `capacity` elements when it is non-null.
pub(crate) unsafe fn clear_output<T>(slots: *mut T, capacity: usize) -> Result<(), c_int> {
    if capacity == 0 {
        return Ok(());
    }
    if slots.is_null() {
        return Err(-libc::EINVAL);
    }
    let bytes = capacity
        .checked_mul(std::mem::size_of::<T>())
        .ok_or(-libc::EOVERFLOW)?;
    if bytes > isize::MAX as usize {
        return Err(-libc::EOVERFLOW);
    }
    unsafe { ptr::write_bytes(slots.cast::<u8>(), 0, bytes) };
    Ok(())
}

/// The one `ContextError` mapping of the C boundary. A provider symbol that
/// is missing at run time is an unsupported feature, never "no such file":
/// the ABI policy that `provider_unavailable` normalizes the same condition to
/// `-ENOSYS` (`rados_context::tests::missing_provider_symbol_maps_to_unsupported`).
pub(crate) fn context_errno(error: ContextError) -> c_int {
    match error {
        ContextError::MissingSymbol(_) => -libc::ENOSYS,
        ContextError::Remote(status) => status,
        ContextError::Allocation => -libc::ENOMEM,
        ContextError::InvalidInput | ContextError::InvalidNamespace => -libc::EINVAL,
    }
}

/// Admit a caller's live ioctx as an owned context pair. Every C entry point
/// that takes a bare `rbd_ioctx_t` starts here, so a null ioctx is `-EINVAL`
/// and a provider failure keeps its [`context_errno`] mapping.
pub(crate) fn open_contexts(io: *mut c_void) -> Result<RadosContextPair, c_int> {
    if io.is_null() {
        return Err(-libc::EINVAL);
    }
    unsafe { RadosContextPair::duplicate_from(io) }.map_err(context_errno)
}

pub(crate) fn snapshot_errno(error: SnapshotObserveError) -> c_int {
    match error {
        SnapshotObserveError::Read(error) => read_errno(error),
        SnapshotObserveError::Refresh(SnapshotRefreshError::Query(error)) => query_errno(error),
        SnapshotObserveError::Refresh(SnapshotRefreshError::Observation(
            SnapshotObservationError::VersionChanged { .. },
        )) => -libc::EAGAIN,
        SnapshotObserveError::Refresh(SnapshotRefreshError::Observation(_)) => -libc::EIO,
    }
}

pub(crate) fn observe_parent_chain(
    child_contexts: &RadosContextPair,
    child: &ImageHeadObservation,
    mut overlap: u64,
) -> Result<Vec<ParentLayer>, c_int> {
    let mut layers: Vec<ParentLayer> = Vec::new();
    let mut seen = HashSet::new();
    let mut next_parent = child.head.parent().cloned();
    while let Some(parent) = next_parent.take() {
        // Ordinary clone parents are opened only for the selected revision's
        // positive overlap. A zero-overlap snapshot can retain stale parent
        // identity in its metadata, but that parent is not part of the opened
        // image context (and therefore cannot be visited by load2).
        if !ordinary_parent_is_opened(overlap) {
            break;
        }
        if !seen.insert((
            parent.pool,
            parent.namespace.clone(),
            parent.image_id.clone(),
            parent.snapshot_id,
        )) {
            return Err(-libc::EIO);
        }
        let source = layers
            .last()
            .map(|layer| &layer.contexts)
            .unwrap_or(child_contexts);
        let mut contexts = source.for_parent(&parent).map_err(context_errno)?;
        let (observed, snapshot) = restart_on_header_change(
            "parent observation",
            || {
                let observed = contexts
                    .observe_read_only_head_by_id_allocated(parent.image_id.clone())
                    .map_err(|error| StageError::Failed(head_errno(error)))?;
                let snapshot = contexts
                    .observe_snapshot_allocated(
                        &observed.head,
                        &parent.image_id,
                        parent.snapshot_id,
                    )
                    .map_err(snapshot_stage_error)?;
                Ok((observed, snapshot))
            },
            StageError::header_advanced,
        )
        .map_err(StageError::errno)?;
        let (metadata_pool, namespace) = contexts.metadata_location();
        let parent_pool = parent.pool;
        let parent_namespace = parent.namespace.clone();
        let parent_image_id = parent.image_id.clone();
        let parent_snapshot_id = parent.snapshot_id;
        let locator = DataLocator::from_snapshot(
            &observed.head,
            &snapshot,
            metadata_pool,
            namespace.to_vec(),
        )
        .map_err(query_errno)?;
        let layout = locator.layout().clone();
        if overlap > layout.image_size() {
            return Err(-libc::EIO);
        }
        contexts
            .bind_data_pool_for_header(observed.head.header())
            .map_err(context_errno)?;
        contexts.select_data_snapshot(parent.snapshot_id);
        next_parent = observed.head.parent().cloned();
        overlap = snapshot.parent_overlap().unwrap_or(0);
        // A live migration destination reads its absent revisions from the
        // migration source instead of its own header parent; the source view
        // brings its own ancestry (spec migration-lifecycle "Clone child reads
        // through a live destination parent").
        #[cfg(feature = "experimental-write")]
        let migration_source = crate::migration_api::native_import_view_for_destination_snapshot(
            &contexts,
            &parent_image_id,
            observed.head.header().features,
            parent_snapshot_id,
            None,
        )?;
        #[cfg(feature = "experimental-write")]
        if migration_source.is_some() {
            next_parent = None;
            overlap = layout.image_size();
        }
        layers.push(ParentLayer {
            contexts,
            layout,
            pool: parent_pool,
            namespace: parent_namespace,
            image_id: parent_image_id,
            snapshot_id: parent_snapshot_id,
            head_size: observed.head.header().size,
            features: observed.head.header().features,
            has_parent: observed.head.parent().is_some(),
            crypto: Arc::new(arc_swap::ArcSwapOption::empty()),
            parent_overlap: overlap,
            #[cfg(feature = "experimental-write")]
            migration_source,
        });
    }
    Ok(layers)
}

fn ordinary_parent_is_opened(selected_overlap: u64) -> bool {
    selected_overlap > 0
}

/// A stage of a coordinated metadata observation failed, or one of its reads
/// saw a header newer than the head it depends on (restart from the header).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StageError {
    HeaderAdvanced,
    Failed(c_int),
}

impl StageError {
    fn header_advanced(&self) -> bool {
        *self == Self::HeaderAdvanced
    }

    /// Errno once restarts are exhausted: the observation stayed incoherent.
    fn errno(self) -> c_int {
        match self {
            Self::HeaderAdvanced => -libc::EAGAIN,
            Self::Failed(status) => status,
        }
    }
}

impl From<c_int> for StageError {
    fn from(status: c_int) -> Self {
        Self::Failed(status)
    }
}

/// Only a snapshot reply from a newer header proves forward progress.
fn snapshot_stage_error(error: SnapshotObserveError) -> StageError {
    match error {
        SnapshotObserveError::Refresh(SnapshotRefreshError::Observation(
            SnapshotObservationError::VersionChanged {
                expected, observed, ..
            },
        )) if observed > expected => StageError::HeaderAdvanced,
        error => StageError::Failed(snapshot_errno(error)),
    }
}

fn resolve_named_snapshot(
    contexts: &mut RadosContextPair,
    observed: &ImageHeadObservation,
    name: &[u8],
) -> Result<SnapshotObservation, StageError> {
    let mut selected = None;
    for &id in &observed.head.snap_context().ids {
        // A snapshot of the observed SnapContext that no longer exists was
        // removed after the head was read.
        let info = contexts
            .observe_snapshot_info_allocated(&observed.image_id, id)
            .map_err(|error| match error {
                ClassReadError::Remote(status) if status == -libc::ENOENT => {
                    StageError::HeaderAdvanced
                }
                _ => StageError::Failed(read_errno(error)),
            })?;
        if info.user_version > observed.head.user_version() {
            return Err(StageError::HeaderAdvanced);
        }
        if info.user_version != observed.head.user_version() {
            return Err(StageError::Failed(-libc::EAGAIN));
        }
        if info.value.namespace == SnapshotNamespace::User && info.value.name == name {
            if selected.is_some() {
                return Err(StageError::Failed(-libc::EIO));
            }
            selected = Some(id);
        }
    }
    let id = selected.ok_or(-libc::ENOENT)?;
    let snapshot = contexts
        .observe_snapshot_allocated(&observed.head, &observed.image_id, id)
        .map_err(snapshot_stage_error)?;
    if snapshot.info().namespace != SnapshotNamespace::User || snapshot.info().name != name {
        return Err(StageError::Failed(-libc::EAGAIN));
    }
    Ok(snapshot)
}

/// Map a format-1 observation failure to its public errno. A marker header is
/// a valid format-1 image (its record is read by the observation); a marker
/// without a record is `-EIO` (V1-1/D2).
pub(crate) fn legacy_errno(error: LegacyObserveError) -> c_int {
    match error {
        LegacyObserveError::Read(status) => status,
        LegacyObserveError::Legacy(error) => error.errno(),
        LegacyObserveError::MigrationRecord(status) => status,
        LegacyObserveError::InvalidName => -libc::EINVAL,
    }
}

/// Build a USER [`SnapshotObservation`] from a legacy snapshot record joined to
/// its head at the head's user version.
fn legacy_snapshot_observation(
    head: &rustyrbd::HeadObservation,
    info: &SnapshotInfo,
) -> Result<SnapshotObservation, c_int> {
    let version = head.user_version();
    SnapshotObservation::assemble(
        head,
        SnapshotInputs {
            info: Versioned {
                value: info.clone(),
                user_version: version,
            },
            flags: Versioned {
                value: 0,
                user_version: version,
            },
            parent_overlap: Versioned {
                value: None,
                user_version: version,
            },
            protection: Versioned {
                value: 0,
                user_version: version,
            },
        },
    )
    .map_err(|_| -libc::EIO)
}

/// Assemble a format-1 image handle from an already observed legacy head.
/// `selected` names a USER snapshot to select, or `None` for the head view.
fn build_legacy_handle(
    mut contexts: RadosContextPair,
    name: &[u8],
    head: rustyrbd::HeadObservation,
    snapshots: Vec<SnapshotInfo>,
    selected: Option<SnapshotInfo>,
) -> Result<Box<ImageHandle>, c_int> {
    let selected_snapshot = selected
        .map(|info| legacy_snapshot_observation(&head, &info))
        .transpose()?;
    let zero = ImageTimestamp {
        seconds: 0,
        nanoseconds: 0,
    };
    let timestamps = ImageTimestamps {
        create: zero,
        access: zero,
        modify: zero,
    };
    let mut layout = ImageLayout::from_header_with_stripe(head.header(), None)
        .map_err(|_| -libc::EIO)?
        .with_legacy_object_names();
    if let Some(snapshot) = &selected_snapshot {
        layout = layout.with_image_size(snapshot.info().image_size);
    }
    contexts
        .bind_data_pool_for_header(head.header())
        .map_err(context_errno)?;
    if let Some(snapshot) = &selected_snapshot {
        contexts.select_data_snapshot(snapshot.info().id);
    }
    Ok(Box::new(ImageHandle {
        _contexts: contexts,
        observed: ImageHeadObservation {
            image_id: name.to_vec(),
            head,
        },
        image_name: name.to_vec(),
        #[cfg(feature = "experimental-open")]
        old_format: true,
        timestamps,
        selected_snapshot,
        #[cfg(feature = "experimental-open")]
        legacy_snapshots: Some(snapshots),
        layout,
        parent_overlap: 0,
        parents: Vec::new(),
        read_only_cryptor: Arc::new(arc_swap::ArcSwapOption::empty()),
        selected_view: Mutex::new(None),
        #[cfg(feature = "experimental-open")]
        head_view: Mutex::new((0, None)),
        #[cfg(feature = "experimental-open")]
        selected_generation: std::sync::atomic::AtomicU64::new(0),
        #[cfg(feature = "experimental-open")]
        open_kind: ImageOpenKind::UserReadOnly,
        #[cfg(feature = "experimental-open")]
        updates: None,
        #[cfg(feature = "experimental-open")]
        update_watch: None,
        #[cfg(feature = "experimental-open")]
        event_socket: Arc::new(quiesce::ImageEvents::default()),
        #[cfg(feature = "experimental-open")]
        quiesce_watchers: crate::rados_context::QuiesceWatchers::new(0),
        #[cfg(feature = "experimental-write")]
        writer: None,
        #[cfg(all(feature = "experimental-aio", feature = "experimental-write"))]
        read_admission: None,
        #[cfg(feature = "experimental-write")]
        native_import_view: None,
        #[cfg(feature = "experimental-write")]
        native_source_chain: None,
        activity: Arc::new(ImageActivity::default()),
        #[cfg(feature = "experimental-aio")]
        strand: Default::default(),
    }))
}

/// Open a format-1 image by name, optionally selecting a USER snapshot.
pub(crate) fn open_read_only_legacy(
    mut contexts: RadosContextPair,
    name: &[u8],
    snapshot_name: Option<&[u8]>,
) -> Result<Box<ImageHandle>, c_int> {
    let legacy = contexts.observe_legacy_head(name).map_err(legacy_errno)?;
    let selected = match snapshot_name.filter(|name| !name.is_empty()) {
        Some(snapshot_name) => Some(
            legacy
                .snapshots
                .iter()
                .find(|snapshot| snapshot.name == snapshot_name)
                .cloned()
                .ok_or(-libc::ENOENT)?,
        ),
        None => None,
    };
    build_legacy_handle(contexts, name, legacy.head, legacy.snapshots, selected)
}

/// Open one read-only version of an already observed handle: a named USER
/// snapshot, or the head when `snapshot_name` is `None`. A format-1 handle
/// selects through its `<name>.rbd` snapshot list, a format-2 handle through
/// the per-ID snapshot record; the ONE format decision of a version open.
pub(crate) fn open_source_version(
    contexts: RadosContextPair,
    source: &ImageHandle,
    snapshot_name: Option<&[u8]>,
) -> Result<Box<ImageHandle>, c_int> {
    // A format-1 handle's `image_id` is its name: it has no v2 ID object.
    if source.is_legacy() {
        open_read_only_legacy(contexts, &source.observed.image_id, snapshot_name)
    } else {
        open_read_only_with_pair(contexts, &source.observed.image_id, true, snapshot_name)
    }
}

/// Open a format-1 image view selecting one USER snapshot by its stable ID.
pub(crate) fn open_legacy_snapshot_view_by_id(
    mut contexts: RadosContextPair,
    name: &[u8],
    snapshot_id: u64,
) -> Result<Box<ImageHandle>, c_int> {
    let legacy = contexts.observe_legacy_head(name).map_err(legacy_errno)?;
    let selected = legacy
        .snapshots
        .iter()
        .find(|snapshot| snapshot.id == snapshot_id)
        .cloned()
        .ok_or(-libc::ENOENT)?;
    build_legacy_handle(
        contexts,
        name,
        legacy.head,
        legacy.snapshots,
        Some(selected),
    )
}

pub(crate) fn open_read_only_with_pair(
    mut contexts: RadosContextPair,
    selector: &[u8],
    by_id: bool,
    snapshot_name: Option<&[u8]>,
) -> Result<Box<ImageHandle>, c_int> {
    // An empty ID is the pinned selector for empty-name format detection.
    let by_name = !by_id || selector.is_empty();
    let image_name = if by_name {
        selector.to_vec()
    } else {
        contexts
            .resolve_open_image_name(selector)
            .map_err(read_errno)?
    };
    // Resolve the v2 ID object first. Only a name-based open whose `rbd_id.<name>`
    // is absent probes the format-1 `<name>.rbd` header.
    let image_id = if by_name {
        match contexts.observe_image_id(selector) {
            Ok(id) => id.value,
            Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => {
                return open_read_only_legacy(contexts, selector, snapshot_name);
            }
            Err(error) => return Err(read_errno(error)),
        }
    } else {
        selector.to_vec()
    };
    // The named snapshot must belong to the observed head: a newer header
    // seen while selecting it restarts the head observation.
    let (observed, selected_snapshot) = restart_on_header_change(
        "open",
        || {
            let observed = contexts
                .observe_read_only_head_by_id_allocated(image_id.clone())
                .map_err(head_errno)?;
            let selected_snapshot = snapshot_name
                .map(|name| resolve_named_snapshot(&mut contexts, &observed, name))
                .transpose()?;
            Ok((observed, selected_snapshot))
        },
        StageError::header_advanced,
    )
    .map_err(StageError::errno)?;
    // Registry initialization of this open: after the metadata/config refresh
    // above and before any watch (doc/spec/rustyrbd/plugin-lifecycle.md).
    crate::metadata_lifecycle::init_plugins(&contexts, &observed.image_id)?;
    let timestamps = contexts
        .observe_image_timestamps(&observed.image_id)
        .map_err(read_errno)?
        .value;
    let layout = if let Some(snapshot) = &selected_snapshot {
        let (pool, namespace) = contexts.metadata_location();
        DataLocator::from_snapshot(&observed.head, snapshot, pool, namespace.to_vec())
            .map_err(query_errno)?
            .layout()
            .clone()
    } else {
        ImageLayout::from_header_with_stripe(observed.head.header(), observed.head.stripe())
            .map_err(|_| -libc::EIO)?
    };
    let parent_overlap = selected_snapshot
        .as_ref()
        .map_or_else(
            || observed.head.parent_overlap(),
            |snapshot| snapshot.parent_overlap(),
        )
        .unwrap_or(0);
    contexts
        .bind_data_pool_for_header(observed.head.header())
        .map_err(context_errno)?;
    if let Some(snapshot) = &selected_snapshot {
        contexts.select_data_snapshot(snapshot.info().id);
    }
    let parents = observe_parent_chain(&contexts, &observed, parent_overlap)?;
    Ok(Box::new(ImageHandle {
        _contexts: contexts,
        observed,
        image_name,
        #[cfg(feature = "experimental-open")]
        old_format: false,
        timestamps,
        selected_snapshot,
        #[cfg(feature = "experimental-open")]
        legacy_snapshots: None,
        layout,
        parent_overlap,
        parents,
        read_only_cryptor: Arc::new(arc_swap::ArcSwapOption::empty()),
        selected_view: Mutex::new(None),
        #[cfg(feature = "experimental-open")]
        head_view: Mutex::new((0, None)),
        #[cfg(feature = "experimental-open")]
        selected_generation: std::sync::atomic::AtomicU64::new(0),
        #[cfg(feature = "experimental-open")]
        open_kind: ImageOpenKind::UserReadOnly,
        #[cfg(feature = "experimental-open")]
        updates: None,
        #[cfg(feature = "experimental-open")]
        update_watch: None,
        #[cfg(feature = "experimental-open")]
        event_socket: Arc::new(quiesce::ImageEvents::default()),
        #[cfg(feature = "experimental-open")]
        quiesce_watchers: crate::rados_context::QuiesceWatchers::new(0),
        #[cfg(feature = "experimental-write")]
        writer: None,
        #[cfg(all(feature = "experimental-aio", feature = "experimental-write"))]
        read_admission: None,
        #[cfg(feature = "experimental-write")]
        native_import_view: None,
        #[cfg(feature = "experimental-write")]
        native_source_chain: None,
        activity: Arc::new(ImageActivity::default()),
        #[cfg(feature = "experimental-aio")]
        strand: Default::default(),
    }))
}

/// Open a public read-only handle with a persistent head and switchable view.
pub(crate) fn open_read_only_image_with_pair(
    contexts: RadosContextPair,
    selector: &[u8],
    by_id: bool,
    snapshot: Option<&[u8]>,
) -> Result<Box<ImageHandle>, c_int> {
    open_image_without_writer(
        contexts,
        selector,
        by_id,
        snapshot,
        ImageOpenKind::UserReadOnly,
    )
}

pub(crate) fn open_image_without_writer(
    contexts: RadosContextPair,
    selector: &[u8],
    by_id: bool,
    snapshot: Option<&[u8]>,
    kind: ImageOpenKind,
) -> Result<Box<ImageHandle>, c_int> {
    let mut handle = open_read_only_with_pair(contexts, selector, by_id, None)?;
    #[cfg(feature = "experimental-write")]
    {
        let view = crate::migration_api::native_import_view_for_image(
            handle.contexts(),
            &handle.observed.image_id,
            handle.observed.head.header().features,
            None,
        )?;
        handle.set_native_import_view(view);
    }
    handle.initialize_updates(kind)?;
    #[cfg(feature = "experimental-open")]
    if let Some(name) = snapshot {
        let status = snap_select::select_named(&handle, Some(name));
        if status != 0 {
            return Err(status);
        }
    }
    #[cfg(not(feature = "experimental-open"))]
    if snapshot.is_some() {
        return Err(-libc::EOPNOTSUPP);
    }
    Ok(handle)
}

unsafe fn open_read_only(
    io: *mut c_void,
    selector: *const c_char,
    image: *mut *mut c_void,
    snap_name: *const c_char,
    by_id: bool,
) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    if io.is_null() || selector.is_null() {
        return -libc::EINVAL;
    }
    let selector = unsafe { CStr::from_ptr(selector) }.to_bytes();
    let contexts = match unsafe { RadosContextPair::duplicate_from(io) } {
        Ok(contexts) => contexts,
        Err(error) => return context_errno(error),
    };
    let snapshot_name =
        (!snap_name.is_null()).then(|| unsafe { CStr::from_ptr(snap_name) }.to_bytes());
    match open_read_only_image_with_pair(contexts, selector, by_id, snapshot_name) {
        Ok(handle) => {
            unsafe { image.write(Box::into_raw(handle).cast()) };
            0
        }
        Err(status) => status,
    }
}

/// Open an image by name in read-only mode, optionally selecting a snapshot.
///
/// # Safety
/// `io` must be a live ioctx from the librados instance of the process.
/// That instance must stay loaded while the image handle lives. `name` and
/// any non-null `snap_name` must be NUL-terminated; `image` must be
/// writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_open_read_only(
    io: *mut c_void,
    name: *const c_char,
    image: *mut *mut c_void,
    snap_name: *const c_char,
) -> c_int {
    unsafe { open_read_only(io, name, image, snap_name, false) }
}

/// Open an image by ID in read-only mode, optionally selecting a snapshot.
///
/// # Safety
/// `io` must be a live ioctx from the librados instance of the process.
/// That instance must stay loaded while the image handle lives. `id` and any
/// non-null `snap_name` must be NUL-terminated; `image` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_open_by_id_read_only(
    io: *mut c_void,
    id: *const c_char,
    image: *mut *mut c_void,
    snap_name: *const c_char,
) -> c_int {
    unsafe { open_read_only(io, id, image, snap_name, true) }
}

/// Close one image and release its private ioctxs.
///
/// AIO completion callbacks may still run when this returns; their pins retain
/// the image owner until they finish. Update subscriptions are drained before
/// returning. Synchronous close from this image's own update callback returns
/// `-EDEADLK` without consuming the handle; close it after that callback returns.
///
/// # Safety
/// `image` must be a live handle returned by this library and closed once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_close(image: *mut c_void) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    #[cfg(feature = "experimental-open")]
    {
        let handle = unsafe { &*image.cast::<ImageHandle>() };
        let dispatching = ImageUpdates::dispatching_owner(Arc::as_ptr(&handle.activity) as usize);
        if dispatching {
            return -libc::EDEADLK;
        }
    }
    let mut handle = unsafe { Box::from_raw(image.cast::<ImageHandle>()) };
    let activity = Arc::clone(&handle.activity);
    activity.close_and_wait_operations();
    let status = handle.shutdown();
    let owner = ImageOwner(handle);
    activity.release_owner(Box::new(move || owner.drop_image()));
    status
}

/// The handle a [`ReadTarget::View`] serves.
enum ReadViewHandle<'a> {
    /// A selected snapshot view, owned for the duration of the accessor.
    Selected(Arc<ImageHandle>),
    /// This handle's own captured head.
    Head(&'a ImageHandle),
}

impl std::ops::Deref for ReadViewHandle<'_> {
    type Target = ImageHandle;

    fn deref(&self) -> &ImageHandle {
        match self {
            Self::Selected(view) => view,
            Self::Head(handle) => handle,
        }
    }
}

/// The read view one accessor serves: a handle without a writer, or the writer
/// of a writable handle.
enum ReadTarget<'a> {
    /// The selected snapshot view, or this handle when none is selected.
    View(ReadViewHandle<'a>),
    /// A writable handle without a selected view: its writer's coherent view,
    /// held under the writer lock for the duration of the accessor.
    #[cfg(feature = "experimental-write")]
    Writer(&'a ImageHandle, std::sync::MutexGuard<'a, FlatImageWriter>),
}

impl ReadTarget<'_> {
    /// The handle whose captured head this access serves.
    #[cfg(feature = "experimental-write")]
    fn handle(&self) -> &ImageHandle {
        match self {
            Self::View(handle) => handle,
            #[cfg(feature = "experimental-write")]
            Self::Writer(handle, _) => handle,
        }
    }
}

/// The one read-view accessor skeleton: image argument check, activity permit,
/// then the selected snapshot view, the writer of a writable handle, or the
/// head fallback. Every read-only accessor resolves its target here, so a new
/// read-view rule lands once; `run` is monomorphized, so no accessor pays an
/// allocation or a dynamic dispatch for it.
fn with_read_view<T>(
    image: *mut c_void,
    run: impl FnOnce(ReadTarget<'_>) -> Result<T, c_int>,
) -> Result<T, c_int> {
    if image.is_null() {
        return Err(-libc::EINVAL);
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = handle.activity.reserve()?;
    #[cfg(feature = "experimental-open")]
    let selected = handle.current_read_view()?;
    #[cfg(not(feature = "experimental-open"))]
    let selected = handle.selected_view();
    if let Some(selected) = selected {
        return run(ReadTarget::View(ReadViewHandle::Selected(selected)));
    }
    #[cfg(feature = "experimental-write")]
    if let Some(writer) = &handle.writer {
        let writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
        return run(ReadTarget::Writer(handle, writer));
    }
    run(ReadTarget::View(ReadViewHandle::Head(handle)))
}

unsafe fn image_scalar(
    image: *mut c_void,
    output: *mut u64,
    value: impl FnOnce(&ImageHandle) -> u64,
    #[cfg(feature = "experimental-write")] writable: impl FnOnce(
        &mut FlatImageWriter,
    ) -> Result<u64, c_int>,
) -> c_int {
    if output.is_null() {
        return -libc::EINVAL;
    }
    let current = match with_read_view(image, |target| match target {
        ReadTarget::View(handle) => Ok(value(&handle)),
        #[cfg(feature = "experimental-write")]
        ReadTarget::Writer(_, mut writer) => writable(&mut writer),
    }) {
        Ok(current) => current,
        Err(status) => return status,
    };
    unsafe { output.write(current) };
    0
}

fn image_info_from_layout(layout: &ImageLayout, order: u8) -> RbdImageInfo {
    let size = layout.image_size();
    let obj_size = layout.object_size();
    let num_objs = layout.object_count();
    let mut block_name_prefix = [0; 24];
    let prefix = layout.object_prefix();
    let copy_len = prefix.len().min(block_name_prefix.len() - 1);
    for (slot, &byte) in block_name_prefix.iter_mut().zip(&prefix[..copy_len]) {
        *slot = byte as c_char;
    }
    RbdImageInfo {
        size,
        obj_size,
        num_objs,
        order: c_int::from(order),
        block_name_prefix,
        parent_pool: -1,
        parent_name: [0; 96],
    }
}

pub(crate) fn read_view_size(handle: &ImageHandle) -> u64 {
    handle.layout.image_size().saturating_sub(
        handle
            .read_only_cryptor
            .load()
            .as_ref()
            .map_or(0, |crypto| crypto.data_offset()),
    )
}

fn read_view_info(handle: &ImageHandle) -> RbdImageInfo {
    let mut info = image_info_from_layout(&handle.layout, handle.observed.head.header().order);
    clip_info_to_data_area(
        &mut info,
        &handle.layout,
        handle
            .read_only_cryptor
            .load()
            .as_ref()
            .map_or(0, |crypto| crypto.data_offset()),
    );
    info
}

/// Report the DATA-area size and the object count for that size. The reference
/// `image_info` derives both from the DATA area, so an installed crypto offset
/// shrinks the reported object count too (spec ffi-encryption "Visible size
/// after format and load").
fn clip_info_to_data_area(info: &mut RbdImageInfo, layout: &ImageLayout, data_offset: u64) {
    info.size = info.size.saturating_sub(data_offset);
    info.num_objs = layout.clone().with_image_size(info.size).object_count();
}

fn crypto_segment_length(extent_length: u64, sector_size: u64) -> Option<usize> {
    if sector_size == 0 {
        return None;
    }
    let max_aligned = (i32::MAX as u64 / sector_size) * sector_size;
    let segment = extent_length.min(max_aligned) / sector_size * sector_size;
    (segment != 0).then_some(segment as usize)
}

/// Return public image geometry in the pinned Ceph 21.2.0 C structure.
///
/// # Safety
/// `image` must be live; `info` must be writable for at least the declared
/// `infosize` bytes and correctly aligned for `RbdImageInfo`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_stat(
    image: *mut c_void,
    info: *mut RbdImageInfo,
    infosize: usize,
) -> c_int {
    if image.is_null() || info.is_null() {
        return -libc::EINVAL;
    }
    if infosize < std::mem::size_of::<RbdImageInfo>() {
        return -libc::ERANGE;
    }
    let current = match with_read_view(image, |target| match target {
        ReadTarget::View(handle) => Ok(read_view_info(&handle)),
        #[cfg(feature = "experimental-write")]
        ReadTarget::Writer(_, mut writer) => {
            let data_offset = writer.cryptor().map_or(0, |crypto| crypto.data_offset());
            let (head, layout) = writer.current()?;
            let mut value = image_info_from_layout(layout, head.header().order);
            clip_info_to_data_area(&mut value, layout, data_offset);
            Ok(value)
        }
    }) {
        Ok(current) => current,
        Err(status) => return status,
    };
    unsafe { info.write(current) };
    0
}

/// Return the size captured by this read-only image observation.
///
/// # Safety
/// `image` must be a live handle returned by this library; `size` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_get_size(image: *mut c_void, size: *mut u64) -> c_int {
    unsafe {
        image_scalar(
            image,
            size,
            read_view_size,
            #[cfg(feature = "experimental-write")]
            |writer| writer.logical_size(),
        )
    }
}

/// Return the captured image feature bits.
///
/// # Safety
/// `image` must be a live handle returned by this library; `features` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_get_features(image: *mut c_void, features: *mut u64) -> c_int {
    unsafe {
        image_scalar(
            image,
            features,
            |handle| handle.observed.head.header().features,
            #[cfg(feature = "experimental-write")]
            |writer| Ok(writer.current()?.0.header().features),
        )
    }
}

/// Return the captured operation feature bits, or zero when absent.
///
/// # Safety
/// `image` must be a live handle returned by this library; `features` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_get_op_features(image: *mut c_void, features: *mut u64) -> c_int {
    unsafe {
        image_scalar(
            image,
            features,
            |handle| handle.observed.head.op_features().unwrap_or(0),
            #[cfg(feature = "experimental-write")]
            |writer| Ok(writer.current()?.0.op_features().unwrap_or(0)),
        )
    }
}

/// Return the captured stripe unit (object size for unstriped images).
///
/// # Safety
/// `image` must be a live handle returned by this library; `unit` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_get_stripe_unit(image: *mut c_void, unit: *mut u64) -> c_int {
    unsafe {
        image_scalar(
            image,
            unit,
            |handle| handle.layout.stripe_unit(),
            #[cfg(feature = "experimental-write")]
            |writer| Ok(writer.current()?.1.stripe_unit()),
        )
    }
}

/// Return the captured stripe count (one for unstriped images).
///
/// # Safety
/// `image` must be a live handle returned by this library; `count` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_get_stripe_count(image: *mut c_void, count: *mut u64) -> c_int {
    unsafe {
        image_scalar(
            image,
            count,
            |handle| handle.layout.stripe_count(),
            #[cfg(feature = "experimental-write")]
            |writer| Ok(writer.current()?.1.stripe_count()),
        )
    }
}

/// Return the captured head flags.
///
/// # Safety
/// `image` must be a live image handle and `flags` writable for one `u64`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_get_flags(image: *mut c_void, flags: *mut u64) -> c_int {
    unsafe {
        image_scalar(
            image,
            flags,
            |handle| {
                handle
                    .selected_snapshot
                    .as_ref()
                    .map_or_else(|| handle.observed.head.flags(), SnapshotObservation::flags)
            },
            #[cfg(feature = "experimental-write")]
            |writer| Ok(writer.current()?.0.flags()),
        )
    }
}

/// Return the head's parent overlap: the ordinary header overlap, or the live
/// migration overlap of a live migration destination.
///
/// # Safety
/// `image` must be a live image handle and `overlap` writable for one `u64`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_get_overlap(image: *mut c_void, overlap: *mut u64) -> c_int {
    if image.is_null() || overlap.is_null() {
        return -libc::EINVAL;
    }
    let value = match with_read_view(image, read_view_overlap) {
        Ok(value) => value,
        Err(status) => return status,
    };
    unsafe { overlap.write(value) };
    0
}

/// The overlap this read view serves: a live migration destination computes it
/// from the destination spec, not from the captured header record.
fn read_view_overlap(target: ReadTarget<'_>) -> Result<u64, c_int> {
    // A live migration destination computes its overlap from the destination
    // spec, not the captured header record.
    #[cfg(feature = "experimental-write")]
    if target.handle().observed.head.header().features & (1 << 9) != 0 {
        return crate::migration_api::migration_overlap(target.handle());
    }
    match target {
        ReadTarget::View(handle) => Ok(handle.parent_overlap),
        #[cfg(feature = "experimental-write")]
        ReadTarget::Writer(_, mut writer) => Ok(writer.current()?.0.parent_overlap().unwrap_or(0)),
    }
}

/// Report whether this image uses the legacy (format-1) on-disk header.
///
/// # Safety
/// `image` must be a live image handle and `old` writable for one byte.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_get_old_format(image: *mut c_void, old: *mut u8) -> c_int {
    if image.is_null() || old.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    #[cfg(feature = "experimental-open")]
    let value = u8::from(handle.is_legacy());
    #[cfg(not(feature = "experimental-open"))]
    let value = 0u8;
    unsafe { old.write(value) };
    0
}

/// Return the effective pool ID selected for this image's data ioctx.
///
/// # Safety
/// `image` must be a live image handle returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_get_data_pool_id(image: *mut c_void) -> i64 {
    if image.is_null() {
        return -libc::EINVAL as i64;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return i64::from(status),
    };
    #[cfg(feature = "experimental-write")]
    if let Some(writer) = &handle.writer {
        let mut writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
        return writer.data_pool_id().unwrap_or_else(i64::from);
    }
    handle._contexts.data_pool_id()
}

fn copy_c_string(buffer: *mut c_char, capacity: usize, bytes: &[u8]) -> c_int {
    if buffer.is_null() || bytes.contains(&0) {
        return -libc::EINVAL;
    }
    let Some(required) = bytes.len().checked_add(1) else {
        return -libc::EOVERFLOW;
    };
    if capacity < required {
        return -libc::ERANGE;
    }
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), buffer.cast::<u8>(), bytes.len());
        buffer.add(bytes.len()).write(0);
    }
    0
}

/// Return this image context's current name.
///
/// # Safety
/// `image` must be a live image handle, `size` writable, and a non-null
/// `buffer` writable for the incoming `*size` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_get_name(
    image: *mut c_void,
    buffer: *mut c_char,
    size: *mut usize,
) -> c_int {
    if image.is_null() || size.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    let name = handle.current_image_name();
    let Some(required) = name.len().checked_add(1) else {
        return -libc::EOVERFLOW;
    };
    let capacity = unsafe { size.read() };
    unsafe { size.write(required) };
    copy_c_string(buffer, capacity, &name)
}

fn copy_image_timestamp(
    image: *mut c_void,
    output: *mut libc::timespec,
    select: impl FnOnce(&rustyrbd::ImageTimestamps) -> rustyrbd::ImageTimestamp,
) -> c_int {
    if image.is_null() || output.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    let timestamp = select(&handle.timestamps);
    unsafe {
        output.write(libc::timespec {
            tv_sec: timestamp.seconds.into(),
            tv_nsec: timestamp.nanoseconds.into(),
        });
    }
    0
}

/// Return the creation time captured when this image was opened.
///
/// # Safety
/// `image` must be a live image handle and `output` writable for one `timespec`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_get_create_timestamp(
    image: *mut c_void,
    output: *mut libc::timespec,
) -> c_int {
    copy_image_timestamp(image, output, |times| times.create)
}

/// Return the access time captured when this image was opened.
///
/// # Safety
/// `image` must be a live image handle and `output` writable for one `timespec`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_get_access_timestamp(
    image: *mut c_void,
    output: *mut libc::timespec,
) -> c_int {
    copy_image_timestamp(image, output, |times| times.access)
}

/// Return the modification time captured when this image was opened.
///
/// # Safety
/// `image` must be a live image handle and `output` writable for one `timespec`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_get_modify_timestamp(
    image: *mut c_void,
    output: *mut libc::timespec,
) -> c_int {
    copy_image_timestamp(image, output, |times| times.modify)
}

/// Copy the stable image ID into a caller-owned NUL-terminated buffer.
///
/// # Safety
/// `image` is live and `buffer` is writable for `capacity` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_get_id(
    image: *mut c_void,
    buffer: *mut c_char,
    capacity: usize,
) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    // A format-1 image has no ID object.
    #[cfg(feature = "experimental-open")]
    if handle.is_legacy() {
        return -libc::EINVAL;
    }
    #[cfg(feature = "experimental-write")]
    if let Some(writer) = &handle.writer {
        let writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
        return copy_c_string(buffer, capacity, writer.image_id());
    }
    copy_c_string(buffer, capacity, &handle.observed.image_id)
}

/// Copy the selected data-object prefix into a NUL-terminated buffer.
///
/// # Safety
/// `image` is live and `buffer` is writable for `capacity` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_get_block_name_prefix(
    image: *mut c_void,
    buffer: *mut c_char,
    capacity: usize,
) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    if let Some(selected) = handle.selected_view() {
        return copy_c_string(buffer, capacity, selected.layout.object_prefix());
    }
    #[cfg(feature = "experimental-write")]
    if let Some(writer) = &handle.writer {
        let mut writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
        return match writer.current() {
            Ok((_, layout)) => copy_c_string(buffer, capacity, layout.object_prefix()),
            Err(status) => status,
        };
    }
    copy_c_string(buffer, capacity, handle.layout.object_prefix())
}

/// Resolve a missing head-object span through selected parent snapshots.
/// Ancestry depth affects work, not the process stack.
unsafe fn read_missing_parent_span(
    handle: &ImageHandle,
    overlap: u64,
    offset: u64,
    length: u64,
    buffer: *mut c_char,
    object: &mut Vec<u8>,
) -> Result<(), c_int> {
    let output = unsafe { std::slice::from_raw_parts_mut(buffer.cast::<u8>(), length as usize) };
    read_parent_chain_span(handle, 0, overlap, offset, output, object)
}

fn read_parent_chain_span(
    handle: &ImageHandle,
    layer_index: usize,
    overlap: u64,
    offset: u64,
    output: &mut [u8],
    object: &mut Vec<u8>,
) -> Result<(), c_int> {
    crate::parent_read::read_parent_layers(
        |index| handle.parents.get(index).map(ParentLayer::data_layer),
        layer_index,
        overlap,
        offset,
        output,
        object,
    )
}

/// Fill one logical head span, consulting parents only for absent objects.
unsafe fn read_head(
    handle: &ImageHandle,
    offset: u64,
    length: u64,
    buffer: *mut c_char,
    object: &mut Vec<u8>,
) -> Result<(), c_int> {
    let mut completed = 0u64;
    while completed < length {
        let logical = offset + completed;
        let extent = handle
            .layout
            .first_extent(logical, length - completed)
            .ok_or(-libc::EIO)?;
        let segment = extent.length.min(i32::MAX as u64) as usize;
        if segment == 0 {
            return Err(-libc::EIO);
        }
        handle
            .layout
            .write_object_name(extent.object_number, object);
        if object.contains(&0) {
            return Err(-libc::EIO);
        }
        object.push(0);
        let destination = unsafe { buffer.add(completed as usize) };
        #[cfg(feature = "experimental-write")]
        let native_import_complete = match handle.native_import_view.as_deref() {
            Some(source) => {
                let object_name = CStr::from_bytes_with_nul(object).map_err(|_| -libc::EIO)?;
                let complete = source.object_revision_complete(object_name)?;
                if !complete {
                    unsafe { source.read_into(logical, segment, destination)? };
                    completed += segment as u64;
                    continue;
                }
                Some(true)
            }
            None => None,
        };
        let read = unsafe {
            handle._contexts.read_data_object(
                object.as_ptr().cast(),
                destination,
                segment,
                extent.object_offset,
            )
        };
        if read == -libc::ENOENT {
            #[cfg(feature = "experimental-write")]
            if native_import_complete == Some(true) {
                unsafe { ptr::write_bytes(destination, 0, segment) };
            } else {
                let inherited = handle
                    .parent_overlap
                    .saturating_sub(logical)
                    .min(segment as u64);
                if inherited != 0 {
                    unsafe {
                        read_missing_parent_span(
                            handle,
                            handle.parent_overlap,
                            logical,
                            inherited,
                            destination,
                            object,
                        )?
                    };
                }
                unsafe {
                    ptr::write_bytes(
                        destination.add(inherited as usize),
                        0,
                        segment - inherited as usize,
                    )
                };
            }
            #[cfg(not(feature = "experimental-write"))]
            {
                let inherited = handle
                    .parent_overlap
                    .saturating_sub(logical)
                    .min(segment as u64);
                if inherited != 0 {
                    unsafe {
                        read_missing_parent_span(
                            handle,
                            handle.parent_overlap,
                            logical,
                            inherited,
                            destination,
                            object,
                        )?
                    };
                }
                unsafe {
                    ptr::write_bytes(
                        destination.add(inherited as usize),
                        0,
                        segment - inherited as usize,
                    )
                };
            }
        } else if read < 0 {
            return Err(read);
        } else if read as usize > segment {
            return Err(-libc::EIO);
        } else {
            unsafe { ptr::write_bytes(destination.add(read as usize), 0, segment - read as usize) };
        }
        completed += segment as u64;
    }
    Ok(())
}

/// Read and decrypt one parentless crypto range, preserving sparse objects as
/// logical zeroes instead of decrypting all-zero ciphertext.
unsafe fn read_encrypted_head(
    handle: &ImageHandle,
    crypto: &rustyrbd::luks::Cryptor,
    logical_offset: u64,
    length: u64,
    buffer: *mut u8,
    object: &mut Vec<u8>,
) -> Result<(), c_int> {
    let sector = crypto.sector_size() as u64;
    if !logical_offset.is_multiple_of(sector) || !length.is_multiple_of(sector) {
        return Err(-libc::EINVAL);
    }
    let raw_offset = crypto
        .raw_offset(logical_offset)
        .map_err(|_| -libc::EOVERFLOW)?;
    let raw_end = raw_offset.checked_add(length).ok_or(-libc::EOVERFLOW)?;
    let overlap = crate::parent_read::data_area_overlap(handle.parent_overlap, Some(crypto));
    let extended = (raw_end > handle.layout.image_size())
        .then(|| handle.layout.clone().with_image_size(raw_end));
    let layout = extended.as_ref().unwrap_or(&handle.layout);
    let mut completed = 0u64;
    while completed < length {
        let extent = layout
            .first_extent(
                raw_offset + completed,
                (length - completed).min((i32::MAX as u64 / sector) * sector),
            )
            .ok_or(-libc::EIO)?;
        let segment = crypto_segment_length(extent.length, 16).ok_or(-libc::EIO)?;
        object.clear();
        handle
            .layout
            .write_object_name(extent.object_number, object);
        if object.contains(&0) {
            return Err(-libc::EIO);
        }
        object.push(0);
        let destination = unsafe { buffer.add(completed as usize) };
        #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
        {
            let name = CStr::from_bytes_with_nul(object).map_err(|_| -libc::EIO)?;
            match handle
                ._contexts
                .read_sparse_data_object(name, segment, extent.object_offset)
            {
                Ok(reply) => crate::rados_context::sparse_read::decrypt_reply(
                    reply,
                    extent.object_offset,
                    logical_offset + completed,
                    unsafe { std::slice::from_raw_parts_mut(destination, segment) },
                    crypto,
                )?,
                Err(status) if status == -libc::ENOENT => {
                    let logical = logical_offset + completed;
                    let inherited = overlap.saturating_sub(logical).min(segment as u64);
                    if inherited != 0 {
                        unsafe {
                            read_missing_parent_span(
                                handle,
                                overlap,
                                logical,
                                inherited,
                                destination.cast(),
                                object,
                            )?
                        };
                    }
                    unsafe {
                        ptr::write_bytes(
                            destination.add(inherited as usize),
                            0,
                            segment - inherited as usize,
                        )
                    };
                }
                Err(status) => return Err(status),
            }
            completed += segment as u64;
            continue;
        }
        #[cfg(not(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64")))]
        {
            let read = unsafe {
                handle._contexts.read_data_object(
                    object.as_ptr().cast(),
                    destination.cast(),
                    segment,
                    extent.object_offset,
                )
            };
            if read == -libc::ENOENT {
                let logical = logical_offset + completed;
                let inherited = overlap.saturating_sub(logical).min(segment as u64);
                if inherited != 0 {
                    unsafe {
                        read_missing_parent_span(
                            handle,
                            overlap,
                            logical,
                            inherited,
                            destination.cast(),
                            object,
                        )?
                    };
                }
                unsafe {
                    ptr::write_bytes(
                        destination.add(inherited as usize),
                        0,
                        segment - inherited as usize,
                    )
                };
                completed += segment as u64;
                continue;
            }
            if read < 0 || read as usize > segment || !(read as u64).is_multiple_of(16) {
                return Err(if read < 0 { read } else { -libc::EIO });
            }
            crypto
                .crypt_blocks(
                    unsafe { std::slice::from_raw_parts_mut(destination, read as usize) },
                    logical_offset + completed,
                    true,
                )
                .map_err(|_| -libc::EIO)?;
            unsafe { ptr::write_bytes(destination.add(read as usize), 0, segment - read as usize) };
            completed += segment as u64;
        }
    }
    Ok(())
}

/// Read one native-import writable HEAD, falling back only when the local
/// DATA object is absent. Existing short or empty objects remain authoritative.
#[cfg(feature = "experimental-write")]
unsafe fn read_native_import_head(
    handle: &ImageHandle,
    layout: &ImageLayout,
    offset: u64,
    length: u64,
    buffer: *mut c_char,
) -> Result<(), c_int> {
    let source = handle.native_import_view.as_deref().ok_or(-libc::EIO)?;
    let mut completed = 0u64;
    let mut object = Vec::new();
    while completed < length {
        let logical = offset + completed;
        let extent = layout
            .first_extent(logical, length - completed)
            .ok_or(-libc::EIO)?;
        let segment = extent.length.min(i32::MAX as u64) as usize;
        if segment == 0 {
            return Err(-libc::EIO);
        }
        object.clear();
        layout.write_object_name(extent.object_number, &mut object);
        if object.contains(&0) {
            return Err(-libc::EIO);
        }
        object.push(0);
        let destination = unsafe { buffer.add(completed as usize) };
        let object_name = CStr::from_bytes_with_nul(&object).map_err(|_| -libc::EIO)?;
        if !source.object_revision_complete(object_name)? {
            unsafe {
                source.read_into_for_state(
                    source.migration_state(),
                    logical,
                    segment,
                    destination,
                )?
            };
            completed += segment as u64;
            continue;
        }
        let read = unsafe {
            handle._contexts.read_data_object(
                object.as_ptr().cast(),
                destination,
                segment,
                extent.object_offset,
            )
        };
        if read == -libc::ENOENT {
            unsafe { ptr::write_bytes(destination, 0, segment) };
        } else if read < 0 {
            return Err(read);
        } else if read as usize > segment {
            return Err(-libc::EIO);
        } else {
            unsafe { ptr::write_bytes(destination.add(read as usize), 0, segment - read as usize) };
        }
        completed += segment as u64;
    }
    Ok(())
}

/// Read a native-import destination's DATA range with a loaded destination
/// format: an imported object decrypts the destination's own ciphertext, an
/// object that is not yet imported serves the source's plaintext DATA range.
/// Unaligned requests widen to whole crypto units first and are trimmed.
#[cfg(feature = "experimental-write")]
unsafe fn read_native_import_encrypted(
    handle: &ImageHandle,
    crypto: &rustyrbd::luks::Cryptor,
    offset: u64,
    length: usize,
    buffer: *mut c_char,
) -> Result<(), c_int> {
    if length == 0 {
        return Ok(());
    }
    let sector = crypto.sector_size() as u64;
    let start = offset / sector * sector;
    let end = offset
        .checked_add(length as u64)
        .and_then(|end| end.checked_next_multiple_of(sector))
        .ok_or(-libc::EOVERFLOW)?;
    if start == offset && end - offset == length as u64 {
        return unsafe { read_native_import_units(handle, crypto, offset, length, buffer) };
    }
    let mut plaintext = vec![0u8; usize::try_from(end - start).map_err(|_| -libc::EOVERFLOW)?];
    unsafe {
        read_native_import_units(
            handle,
            crypto,
            start,
            plaintext.len(),
            plaintext.as_mut_ptr().cast(),
        )?
    };
    unsafe {
        ptr::copy_nonoverlapping(
            plaintext.as_ptr().add((offset - start) as usize).cast(),
            buffer,
            length,
        )
    };
    Ok(())
}

/// One unit-aligned native-import DATA read with a loaded destination format.
#[cfg(feature = "experimental-write")]
unsafe fn read_native_import_units(
    handle: &ImageHandle,
    crypto: &rustyrbd::luks::Cryptor,
    offset: u64,
    length: usize,
    buffer: *mut c_char,
) -> Result<(), c_int> {
    let source = handle.native_import_view.as_deref().ok_or(-libc::EIO)?;
    let data_offset = crypto.data_offset();
    let raw = offset.checked_add(data_offset).ok_or(-libc::EOVERFLOW)?;
    let raw_end = raw.checked_add(length as u64).ok_or(-libc::EOVERFLOW)?;
    let extended = (raw_end > handle.layout.image_size())
        .then(|| handle.layout.clone().with_image_size(raw_end));
    let layout = extended.as_ref().unwrap_or(&handle.layout);
    let mut completed = 0u64;
    let mut object = Vec::new();
    while completed < length as u64 {
        let extent = layout
            .first_extent(raw + completed, length as u64 - completed)
            .ok_or(-libc::EIO)?;
        let segment = crypto_segment_length(extent.length, 16).ok_or(-libc::EIO)?;
        object.clear();
        handle
            .layout
            .write_object_name(extent.object_number, &mut object);
        if object.contains(&0) {
            return Err(-libc::EIO);
        }
        object.push(0);
        let destination = unsafe { buffer.add(completed as usize) };
        let data = offset + completed;
        let object_name = CStr::from_bytes_with_nul(&object).map_err(|_| -libc::EIO)?;
        if !source.object_revision_complete(object_name)? {
            // Not imported yet: the source serves the same DATA range as
            // plaintext through its own crypto chain.
            unsafe {
                source.read_into_for_state(source.migration_state(), data, segment, destination)?
            };
            completed += segment as u64;
            continue;
        }
        #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
        {
            match handle._contexts.read_sparse_data_object(
                object_name,
                segment,
                extent.object_offset,
            ) {
                Ok(reply) => crate::rados_context::sparse_read::decrypt_reply(
                    reply,
                    extent.object_offset,
                    data,
                    unsafe { std::slice::from_raw_parts_mut(destination.cast(), segment) },
                    crypto,
                )?,
                // The revision was complete a moment ago; an object removed
                // since then reads as an absent unit (logical zeroes).
                Err(status) if status == -libc::ENOENT => unsafe {
                    ptr::write_bytes(destination, 0, segment)
                },
                Err(status) => return Err(status),
            }
            completed += segment as u64;
            continue;
        }
        #[cfg(not(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64")))]
        {
            let read = unsafe {
                handle._contexts.read_data_object(
                    object.as_ptr().cast(),
                    destination,
                    segment,
                    extent.object_offset,
                )
            };
            if read == -libc::ENOENT {
                unsafe { ptr::write_bytes(destination, 0, segment) };
            } else if read < 0 || read as usize > segment || !(read as u64).is_multiple_of(16) {
                return Err(if read < 0 { read } else { -libc::EIO });
            } else {
                crypto
                    .crypt_blocks(
                        unsafe {
                            std::slice::from_raw_parts_mut(destination.cast(), read as usize)
                        },
                        data,
                        true,
                    )
                    .map_err(|_| -libc::EIO)?;
                unsafe {
                    ptr::write_bytes(destination.add(read as usize), 0, segment - read as usize)
                };
            }
            completed += segment as u64;
        }
    }
    Ok(())
}

/// Read head-image bytes into a caller-owned buffer.
///
/// # Safety
/// `image` must be a live handle returned by this library. For positive
/// `length`, `buffer` must be writable for that many bytes until return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_read(
    image: *mut c_void,
    offset: u64,
    length: usize,
    buffer: *mut c_char,
) -> isize {
    if image.is_null() || length > isize::MAX as usize || (length > 0 && buffer.is_null()) {
        return -libc::EINVAL as isize;
    }
    match with_read_view(image, |target| match target {
        ReadTarget::View(handle) => unsafe { read_view_bytes(&handle, offset, length, buffer) },
        #[cfg(feature = "experimental-write")]
        ReadTarget::Writer(handle, mut writer) => unsafe {
            read_writer_bytes(handle, &mut writer, offset, length, buffer)
        },
    }) {
        Ok(read) => read,
        Err(status) => status as isize,
    }
}

/// Read one range from a handle that has no writer: the selected snapshot view
/// or the captured head.
///
/// # Safety
/// `buffer` is writable for `length` bytes when `length` is positive.
unsafe fn read_view_bytes(
    handle: &ImageHandle,
    offset: u64,
    length: usize,
    buffer: *mut c_char,
) -> Result<isize, c_int> {
    let image_size = handle.layout.image_size();
    if length == 0 {
        return Ok(0);
    }
    let crypto_state = handle.read_only_cryptor.load();
    if let Some(crypto) = crypto_state.as_ref() {
        let logical_size = image_size
            .checked_sub(crypto.data_offset())
            .ok_or(-libc::EIO)?;
        if offset >= logical_size {
            return Err(-libc::EINVAL);
        }
        let available = (logical_size - offset).min(length as u64) as usize;
        let sector = crypto.sector_size() as u64;
        #[cfg(feature = "experimental-write")]
        if handle.native_import_view.is_some() {
            // The read-only open of a migration destination reads imported
            // objects through the destination format and the rest through the
            // source's plaintext DATA range.
            return unsafe {
                read_native_import_encrypted(handle, crypto, offset, available, buffer)
            }
            .map(|()| available as isize);
        }
        let aligned = offset / sector * sector;
        if aligned == offset && (available as u64).is_multiple_of(sector) {
            let data = unsafe { std::slice::from_raw_parts_mut(buffer.cast::<u8>(), available) };
            let mut object = Vec::new();
            unsafe {
                read_encrypted_head(
                    handle,
                    crypto,
                    offset,
                    available as u64,
                    data.as_mut_ptr().cast(),
                    &mut object,
                )
            }?;
            return Ok(available as isize);
        }
        let raw_end = offset
            .checked_add(available as u64)
            .and_then(|end| end.checked_next_multiple_of(sector))
            .ok_or(-libc::EINVAL)?;
        let mut plaintext = vec![0u8; (raw_end - aligned) as usize];
        let mut object = Vec::new();
        unsafe {
            read_encrypted_head(
                handle,
                crypto,
                aligned,
                plaintext.len() as u64,
                plaintext.as_mut_ptr().cast(),
                &mut object,
            )
        }?;
        unsafe {
            ptr::copy_nonoverlapping(
                plaintext.as_ptr().add((offset - aligned) as usize).cast(),
                buffer,
                available,
            );
        }
        return Ok(available as isize);
    }
    if offset >= image_size {
        return Err(-libc::EINVAL);
    }
    let available = (image_size - offset).min(length as u64);
    let mut object = Vec::new();
    unsafe { read_head(handle, offset, available, buffer, &mut object) }?;
    Ok(available as isize)
}

/// Read one range through a writable handle's writer.
///
/// # Safety
/// `buffer` is writable for `length` bytes when `length` is positive.
#[cfg(feature = "experimental-write")]
unsafe fn read_writer_bytes(
    handle: &ImageHandle,
    writer: &mut FlatImageWriter,
    offset: u64,
    length: usize,
    buffer: *mut c_char,
) -> Result<isize, c_int> {
    let data = if length == 0 {
        &mut []
    } else {
        unsafe { std::slice::from_raw_parts_mut(buffer.cast::<u8>(), length) }
    };
    if handle.native_import_view.is_some() {
        let migration_state = writer
            .migration_state()
            .unwrap_or(crate::image_api::migration::MIGRATION_STATE_PREPARED);
        if migration_state == crate::image_api::migration::MIGRATION_STATE_EXECUTED {
            return Ok(writer.read(offset, data)? as isize);
        }
        if length == 0 {
            return Ok(0);
        }
        if let Some(crypto) = writer.cryptor().cloned() {
            // A loaded destination format makes every offset a DATA
            // offset (spec ffi-encryption "Read").
            let size = writer.logical_size()?;
            if offset >= size {
                return Err(-libc::EINVAL);
            }
            let available = (size - offset).min(length as u64) as usize;
            unsafe { read_native_import_encrypted(handle, &crypto, offset, available, buffer) }?;
            return Ok(available as isize);
        }
        let layout = writer.current()?.1.clone();
        if offset >= layout.image_size() {
            return Err(-libc::EINVAL);
        }
        let available = (layout.image_size() - offset).min(length as u64);
        unsafe { read_native_import_head(handle, &layout, offset, available, buffer) }?;
        return Ok(available as isize);
    }
    Ok(writer.read(offset, data)? as isize)
}

/// Read with RADOS operation flags. The current direct I/O path has no
/// client-side data cache.
///
/// # Safety
/// The pointer and lifetime requirements are those of `rbd_read`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_read2(
    image: *mut c_void,
    offset: u64,
    length: usize,
    buffer: *mut c_char,
    _op_flags: c_int,
) -> isize {
    unsafe { rbd_read(image, offset, length, buffer) }
}

/// Pinned callback signature for the read-iterate entry points: a running
/// offset from the iteration start, the chunk length, a chunk buffer, and the
/// caller argument.
#[cfg(feature = "experimental-open")]
type ReadIterateCallback = unsafe extern "C" fn(
    offset: u64,
    length: usize,
    buffer: *const c_char,
    arg: *mut c_void,
) -> c_int;

/// Read one chunk through the head path, or through the write cache when the
/// image is opened for write.
#[cfg(feature = "experimental-open")]
fn read_iterate_chunk(handle: &ImageHandle, offset: u64, buffer: &mut [u8]) -> c_int {
    #[cfg(feature = "experimental-write")]
    if let Some(writer) = &handle.writer {
        let mut writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
        if handle.native_import_view.is_some() {
            if writer.migration_state()
                == Some(crate::image_api::migration::MIGRATION_STATE_EXECUTED)
            {
                return match writer.read(offset, buffer) {
                    Ok(read) if read == buffer.len() => 0,
                    Ok(_) => -libc::EIO,
                    Err(status) => status,
                };
            }
            if buffer.is_empty() {
                return 0;
            }
            if let Some(crypto) = writer.cryptor().cloned() {
                // A loaded destination format makes every offset a DATA
                // offset (spec ffi-encryption "Read").
                let size = match writer.logical_size() {
                    Ok(size) => size,
                    Err(status) => return status,
                };
                if offset >= size {
                    return -libc::EINVAL;
                }
                let available = (size - offset).min(buffer.len() as u64) as usize;
                return unsafe {
                    read_native_import_encrypted(
                        handle,
                        &crypto,
                        offset,
                        available,
                        buffer.as_mut_ptr().cast(),
                    )
                }
                .map_or_else(
                    |status| status,
                    |()| {
                        if available == buffer.len() {
                            0
                        } else {
                            -libc::EINVAL
                        }
                    },
                );
            }
            let layout = match writer.current() {
                Ok((_, layout)) => layout.clone(),
                Err(status) => return status,
            };
            if offset >= layout.image_size() {
                return -libc::EINVAL;
            }
            let available = (layout.image_size() - offset).min(buffer.len() as u64);
            return unsafe {
                read_native_import_head(
                    handle,
                    &layout,
                    offset,
                    available,
                    buffer.as_mut_ptr().cast(),
                )
            }
            .map_or_else(
                |status| status,
                |_| {
                    if available == buffer.len() as u64 {
                        0
                    } else {
                        -libc::EINVAL
                    }
                },
            );
        }
        return match writer.read(offset, buffer) {
            Ok(read) if read == buffer.len() => 0,
            Ok(_) => -libc::EIO,
            Err(status) => status,
        };
    }
    let image = (handle as *const ImageHandle).cast_mut().cast();
    let read = unsafe {
        rbd_read(
            image,
            offset,
            buffer.len(),
            buffer.as_mut_ptr().cast::<c_char>(),
        )
    };
    if read == buffer.len() as isize {
        0
    } else if read < 0 {
        read as c_int
    } else {
        -libc::EIO
    }
}

/// The stripe period of a read view: the chunk size of an iterate read.
#[cfg(feature = "experimental-open")]
fn read_view_period(handle: &ImageHandle) -> u64 {
    handle
        .layout
        .stripe_unit()
        .saturating_mul(handle.layout.stripe_count())
}

/// Stream one range from the resolved read view: a selected snapshot view or
/// the head directly, or a writable handle's range through its writer.
#[cfg(feature = "experimental-open")]
fn read_iterate_target(
    target: ReadTarget<'_>,
    offset: u64,
    length: u64,
    cb: ReadIterateCallback,
    arg: *mut c_void,
) -> Result<i64, c_int> {
    // The writer's range is read under its lock; the chunks below re-enter the
    // writer per chunk, so the guard is released before the first one.
    let (handle, image_size, period) = match target {
        ReadTarget::View(handle) => {
            let (image_size, period) = (read_view_size(&handle), read_view_period(&handle));
            (handle, image_size, period)
        }
        #[cfg(feature = "experimental-write")]
        ReadTarget::Writer(handle, mut writer) => {
            let image_size = writer.logical_size()?;
            let period = writer.copy_period();
            drop(writer);
            (ReadViewHandle::Head(handle), image_size, period)
        }
    };
    let handle: &ImageHandle = &handle;
    if length == 0 {
        return Ok(0);
    }
    if offset >= image_size {
        return Err(-libc::EINVAL);
    }
    if period == 0 {
        return Err(-libc::EIO);
    }
    let mut off = offset;
    let mut left = (image_size - offset).min(length);
    let mut total_read: i64 = 0;
    while left > 0 {
        let period_off = off - off % period;
        let boundary = period_off.saturating_add(period);
        let read_len = boundary.saturating_sub(off).min(left);
        let mut buffer = vec![0u8; read_len as usize];
        let status = read_iterate_chunk(handle, off, &mut buffer);
        if status != 0 {
            return Err(status);
        }
        let result = unsafe {
            cb(
                total_read as u64,
                read_len as usize,
                buffer.as_ptr().cast::<c_char>(),
                arg,
            )
        };
        if result < 0 {
            return Err(result);
        }
        total_read += read_len as i64;
        left -= read_len;
        off += read_len;
    }
    Ok(total_read)
}

/// Stream an image range to a callback in stripe-period chunks and return the
/// total number of bytes delivered. A negative result is the first failure.
#[cfg(feature = "experimental-open")]
fn read_iterate_impl(
    image: *mut c_void,
    offset: u64,
    length: u64,
    cb: ReadIterateCallback,
    arg: *mut c_void,
) -> i64 {
    if image.is_null() {
        return -libc::EINVAL as i64;
    }
    match with_read_view(image, |target| {
        read_iterate_target(target, offset, length, cb, arg)
    }) {
        Ok(total_read) => total_read,
        Err(status) => status as i64,
    }
}

/// Iterate an image read, delivering stripe-period chunks to a callback.
///
/// # Safety
/// `image` must be a live handle returned by this library and `cb` must be a
/// valid callback that does not retain `buffer` beyond the call.
#[cfg(feature = "experimental-open")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_read_iterate(
    image: *mut c_void,
    offset: u64,
    length: usize,
    cb: ReadIterateCallback,
    arg: *mut c_void,
) -> i64 {
    if length > isize::MAX as usize {
        return -libc::EINVAL as i64;
    }
    read_iterate_impl(image, offset, length as u64, cb, arg)
}

/// Iterate an image read, returning zero on success and the error otherwise.
///
/// # Safety
/// The pointer and callback requirements are those of `rbd_read_iterate`.
#[cfg(feature = "experimental-open")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_read_iterate2(
    image: *mut c_void,
    offset: u64,
    length: u64,
    cb: ReadIterateCallback,
    arg: *mut c_void,
) -> c_int {
    let total = read_iterate_impl(image, offset, length, cb, arg);
    if total > 0 { 0 } else { total as c_int }
}

#[cfg(all(test, feature = "experimental-aio", feature = "experimental-write"))]
mod client_cache_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use deadline::testkit::recv;
    use std::time::Duration;

    const WAIT: Duration = Duration::from_secs(5);
    const SHORT: Duration = Duration::from_secs(3);

    #[test]
    fn output_clearing_rejects_an_overflowing_capacity() {
        assert_eq!(
            unsafe { clear_output(ptr::dangling_mut::<u64>(), usize::MAX) },
            Err(-libc::EOVERFLOW)
        );
        assert_eq!(
            unsafe { clear_output(ptr::dangling_mut::<u8>(), usize::MAX) },
            Err(-libc::EOVERFLOW)
        );
        assert_eq!(unsafe { clear_output(ptr::null_mut::<u8>(), 0) }, Ok(()));
        assert_eq!(
            unsafe { clear_output(ptr::null_mut::<u8>(), 1) },
            Err(-libc::EINVAL)
        );
    }

    #[test]
    fn context_and_class_read_errno_share_one_policy() {
        assert_eq!(
            context_errno(ContextError::MissingSymbol("rbd_get_size".into())),
            -libc::ENOSYS
        );
        assert_eq!(context_errno(ContextError::InvalidInput), -libc::EINVAL);
        assert_eq!(
            context_errno(ContextError::Remote(-libc::EPERM)),
            -libc::EPERM
        );
        assert_eq!(
            read_errno(ClassReadError::Query(QueryError::InvalidSnapshot)),
            -libc::EINVAL
        );
        assert_eq!(
            read_errno(ClassReadError::Query(QueryError::InvalidOutputLimit)),
            -libc::EINVAL
        );
        assert_eq!(read_errno(ClassReadError::InvalidRequest), -libc::EINVAL);
        assert_eq!(read_errno(ClassReadError::InvalidReply), -libc::EIO);
    }

    #[test]
    fn open_contexts_rejects_a_null_ioctx() {
        assert!(matches!(
            open_contexts(ptr::null_mut()),
            Err(status) if status == -libc::EINVAL
        ));
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn close_drains_accepted_data_before_stopping_recovery() {
        use std::time::Duration;

        let activity = Arc::new(ImageActivity::default());
        let submitted = activity.reserve_data_submission().expect("DATA accepted");
        activity.begin_writer_recovery().expect("recovery starts");
        let closing = Arc::clone(&activity);
        let (sent, received) = std::sync::mpsc::channel();
        let closer = std::thread::spawn(move || {
            closing.close_and_wait_operations();
            sent.send(()).unwrap();
        });
        let state = activity.lock();
        let (state, timeout) = activity
            .drained
            .wait_timeout_while(state, Duration::from_secs(3), |state| !state.closing)
            .unwrap();
        if timeout.timed_out() {
            rustyrados::diag!(
                "WARNING TIMEOUT DATA close admission exceeded 3s (close not started)"
            );
            std::process::exit(101);
        }
        assert!(!state.recovery_shutdown);
        drop(state);
        assert!(
            matches!(activity.reserve_data_submission(), Err(status) if status == -libc::ESHUTDOWN)
        );
        assert!(matches!(
            received.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        ));
        activity.finish_writer_recovery(0);
        let permit = submitted
            .admit_data(|| Ok(()))
            .expect("accepted DATA remains admissible");
        permit.wait_turn();
        drop(permit);
        received
            .recv_timeout(Duration::from_secs(3))
            .unwrap_or_else(|_| {
                rustyrados::diag!("WARNING TIMEOUT DATA close drain exceeded 3s (DATA completed)");
                std::process::exit(101);
            });
        closer.join().unwrap();
        assert!(activity.recovery_closing());
    }

    #[cfg(all(feature = "experimental-aio", feature = "experimental-write"))]
    #[test]
    fn provisional_close_keeps_recovery_until_accepted_data_settles() {
        let activity = Arc::new(ImageActivity::default());
        let submitted = activity.reserve_data_submission().unwrap();
        activity.mark_closing().unwrap();
        assert!(!activity.recovery_closing());
        drop(submitted);
        assert!(activity.recovery_closing());
        activity.cancel_close();
        assert!(!activity.recovery_closing());
    }

    #[test]
    fn ordinary_parent_chain_ends_at_zero_selected_overlap() {
        assert!(!ordinary_parent_is_opened(0));
        assert!(ordinary_parent_is_opened(1));
        assert!(ordinary_parent_is_opened(u64::MAX));
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn forwarded_admin_refusal_is_only_an_ack_that_settles_the_request() {
        let requests = rustyrbd::AdminRequests::new(rustyrbd::LockClientId {
            instance: 5,
            watch_cookie: 7,
        });
        let forward = |status: c_int| {
            let sequence = rustyrbd::AdminRequests::allocate_sequence().expect("sequence");
            forward_admin_request_with(
                (
                    &requests,
                    |_: &[u8]| status,
                    std::time::Duration::from_secs(30),
                    b"id".as_slice(),
                ),
                sequence,
                rustyrbd::AdminOperation::Sparsify { sparse_size: 4096 },
                "test",
                |_, _| {},
            )
        };
        assert_eq!(forward(-libc::EOPNOTSUPP), ForwardedAdmin::OwnerRefused);
        assert_eq!(forward(-libc::EROFS), ForwardedAdmin::Settled(-libc::EROFS));
        assert_eq!(
            forward_admin_request(
                Err(-libc::ESHUTDOWN),
                1,
                rustyrbd::AdminOperation::Sparsify { sparse_size: 4096 },
                "test",
                |_, _| {},
            ),
            ForwardedAdmin::Settled(-libc::ESHUTDOWN)
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn image_close_restarts_admin_wait_before_draining_operation() {
        use std::time::{Duration, Instant};

        let activity = Arc::new(ImageActivity::default());
        let operation = activity.reserve_write().expect("operation admitted");
        let requests = Arc::new(rustyrbd::AdminRequests::new(rustyrbd::LockClientId {
            instance: 17,
            watch_cookie: 23,
        }));
        *activity
            .admin_requests
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(Arc::clone(&requests));
        let sequence = rustyrbd::AdminRequests::allocate_sequence().expect("request sequence");
        let request = requests
            .register(sequence, Instant::now(), Duration::from_secs(30))
            .expect("request registered");
        let closing_activity = Arc::clone(&activity);
        let closer = std::thread::spawn(move || closing_activity.close_and_wait_operations());

        let event = request.wait_event(Duration::from_secs(3));
        if event != rustyrbd::AdminRequestEvent::Complete(rustyrbd::ADMIN_REQUEST_RESTART) {
            rustyrados::diag!("WARNING TIMEOUT RBD admin close wait exceeded 3s (request restart)");
            panic!("image close did not restart the accepted admin wait: {event:?}");
        }
        assert!(activity.operations_closing());
        drop(operation);
        closer.join().expect("image close completed");
        assert!(matches!(
            requests.register(sequence, Instant::now(), Duration::ZERO),
            Err(rustyrbd::AdminRequestError::Closed)
        ));
    }

    #[test]
    fn encrypted_read_chunks_stay_sector_aligned_below_provider_limit() {
        let extent = i32::MAX as u64 + 8192;
        assert_eq!(
            crypto_segment_length(extent, 512),
            Some(((i32::MAX as u64 / 512) * 512) as usize)
        );
        assert_eq!(
            crypto_segment_length(extent, 4096),
            Some(((i32::MAX as u64 / 4096) * 4096) as usize)
        );
        assert_eq!(crypto_segment_length(4095, 4096), None);
        assert_eq!(crypto_segment_length(4096, 0), None);
    }

    #[cfg(feature = "experimental-open")]
    unsafe extern "C" fn read_iterate_test_cb(
        _offset: u64,
        _length: usize,
        _buffer: *const c_char,
        _arg: *mut c_void,
    ) -> c_int {
        0
    }

    #[cfg(feature = "experimental-open")]
    #[test]
    fn read_iterate_rejects_a_null_image() {
        assert_eq!(
            unsafe {
                rbd_read_iterate(ptr::null_mut(), 0, 0, read_iterate_test_cb, ptr::null_mut())
            },
            -libc::EINVAL as i64
        );
        assert_eq!(
            unsafe {
                rbd_read_iterate2(ptr::null_mut(), 0, 0, read_iterate_test_cb, ptr::null_mut())
            },
            -libc::EINVAL
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn flush_waits_for_prior_writes_even_when_completion_order_changes() {
        use std::sync::mpsc;

        let activity = Arc::new(ImageActivity::default());
        let first = activity.reserve_write().expect("first write admitted");
        let second = activity.reserve_write().expect("second write admitted");
        let (flush, fence) = activity.reserve_flush().expect("flush admitted");
        assert_eq!(fence, 2);
        let later = activity.reserve_write().expect("later write admitted");
        drop(second);
        let (started_tx, started_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let waiter = {
            let activity = Arc::clone(&activity);
            std::thread::spawn(move || {
                started_tx.send(()).expect("waiter started");
                activity.wait_submission_fence(fence);
                done_tx.send(()).expect("fence completed");
            })
        };
        started_rx.recv().expect("waiter started");
        assert!(matches!(done_rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
        drop(first);
        recv(&done_rx, "RBD write fence", SHORT, "prior write");
        waiter.join().expect("fence waiter");
        drop(later);
        drop(flush);
        activity.close_and_wait_operations();
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn accepted_write_is_in_flush_prefix_but_not_owner_recovery_drain() {
        use std::sync::mpsc;
        let activity = Arc::new(ImageActivity::default());
        assert_eq!(activity.begin_writer_recovery().unwrap(), 0);
        let submission = activity.reserve_write_submission(false).unwrap();
        let (flush, fence) = activity.reserve_flush().unwrap();
        assert_eq!(fence, 1);
        assert_eq!(activity.lock().next_write, 0);
        // Owner work can drain its admitted prefix while this accepted AIO
        // waits outside that prefix; USER flush must still cover the AIO.
        activity.wait_recovery_write_fence(0).unwrap();
        let (tx, rx) = mpsc::channel();
        let waiting = Arc::clone(&activity);
        let waiter = std::thread::spawn(move || {
            waiting.wait_submission_fence(fence);
            tx.send(()).unwrap();
        });
        assert_eq!(activity.lock().completed_submission, 0);
        assert!(rx.try_recv().is_err());
        // A failed worker spawn drops its unadmitted submission the same way.
        drop(submission);
        recv(&rx, "RBD accepted write flush", WAIT, "cancelled");
        waiter.join().unwrap();
        activity.finish_writer_recovery(0);
        drop(flush);
        activity.close_and_wait_operations();
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn cancelled_submission_holes_preserve_admission_and_flush_order() {
        let activity = Arc::new(ImageActivity::default());
        let first = activity.reserve_write_submission(false).unwrap();
        let second = activity.reserve_write_submission(false).unwrap();
        let third = activity.reserve_write_submission(false).unwrap();
        let (flush, fence) = activity.reserve_flush().unwrap();
        drop(second);
        assert_eq!(activity.lock().admitted_submission, 0);
        let first = first.admit().unwrap();
        assert_eq!(first.submission.ticket, Some(1));
        assert_eq!(activity.lock().admitted_submission, 2);
        let third = third.admit().unwrap();
        assert_eq!(third.submission.ticket, Some(2));
        assert_eq!(fence, 3);
        drop(third);
        assert_eq!(activity.lock().completed_submission, 0);
        drop(first);
        activity.wait_submission_fence(fence);
        assert_eq!(activity.lock().completed_write, 2);
        assert_eq!(activity.lock().completed_submission, 3);
        assert!(activity.lock().cancelled_submissions.is_empty());
        drop(flush);
        activity.close_and_wait_operations();
    }

    #[cfg(all(feature = "experimental-aio", feature = "experimental-write"))]
    #[test]
    fn pipelined_writes_overlap_but_never_pass_or_overtake_serial_writes() {
        use std::{sync::mpsc, time::Duration};
        let activity = Arc::new(ImageActivity::default());
        let pipelined = || {
            activity
                .reserve_data_submission()
                .unwrap()
                .admit_pipelined()
                .ok()
                .expect("steady-state DATA write is pipelined")
        };
        // Two writes in flight at once: neither waits for the other.
        let first = pipelined();
        let second = pipelined();
        assert_eq!(first.submission.ticket, Some(1));
        assert_eq!(second.submission.ticket, Some(2));
        // A serial write is admitted behind them and waits for both.
        let serial = activity.reserve_write().unwrap();
        assert_eq!(serial.submission.ticket, Some(3));
        // No pipelined write passes an admitted serial write.
        let later = activity
            .reserve_data_submission()
            .unwrap()
            .admit_pipelined()
            .err()
            .expect("pipelined write passed an admitted serial write");
        let (tx, rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            serial.wait_turn();
            tx.send(()).unwrap();
            drop(serial);
        });
        drop(second);
        assert_eq!(activity.lock().completed_write, 0);
        assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
        drop(first);
        recv(&rx, "RBD serial turn", WAIT, "behind pipelined writes");
        worker.join().unwrap();
        assert_eq!(activity.lock().completed_write, 3);
        assert_eq!(activity.lock().serial_inflight, 0);
        // The serial write completed: the refused write pipelines again.
        let later = later
            .admit_pipelined()
            .ok()
            .expect("idle DATA write is pipelined");
        assert_eq!(later.submission.ticket, Some(4));
        drop(later);
        activity.close_and_wait_operations();
    }

    #[cfg(all(feature = "experimental-aio", feature = "experimental-write"))]
    #[test]
    fn queued_write_pipelines_once_earlier_serial_work_drained() {
        use std::{sync::mpsc, time::Duration};
        let activity = Arc::new(ImageActivity::default());
        // A serial write (e.g. the first write to an object) is in flight.
        let serial = activity.reserve_write().unwrap();
        let queued = activity.reserve_data_submission().unwrap();
        let (tx, rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let ready = queued.await_pipeline_turn();
            tx.send(ready).unwrap();
            queued
        });
        assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
        drop(serial);
        let ready = recv(&rx, "RBD pipeline turn", WAIT, "after serial drain");
        assert!(ready);
        let queued = worker.join().unwrap();
        let admitted = queued
            .admit_pipelined()
            .ok()
            .expect("drained queue pipelines");
        assert_eq!(admitted.submission.ticket, Some(2));
        drop(admitted);
        // Waiting cannot help during recovery: the serial path takes over.
        let fence = activity.begin_writer_recovery().unwrap();
        let blocked = activity.reserve_data_submission().unwrap();
        assert!(!blocked.await_pipeline_turn());
        activity.wait_recovery_write_fence(fence).unwrap();
        activity.finish_writer_recovery(0);
        assert!(blocked.await_pipeline_turn());
        drop(blocked);
        activity.close_and_wait_operations();
    }

    #[cfg(all(feature = "experimental-aio", feature = "experimental-write"))]
    #[test]
    fn recovery_drains_pipelined_writes_and_refuses_new_ones() {
        use std::{sync::mpsc, time::Duration};
        let activity = Arc::new(ImageActivity::default());
        let inflight = activity
            .reserve_data_submission()
            .unwrap()
            .admit_pipelined()
            .ok()
            .unwrap();
        let fence = activity.begin_writer_recovery().unwrap();
        assert_eq!(fence, 1);
        let refused = activity
            .reserve_data_submission()
            .unwrap()
            .admit_pipelined()
            .err()
            .expect("pipelined write admitted during recovery");
        let waiting = Arc::clone(&activity);
        let (tx, rx) = mpsc::channel();
        let waiter =
            std::thread::spawn(move || tx.send(waiting.wait_recovery_write_fence(fence)).unwrap());
        assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
        drop(inflight);
        assert_eq!(
            recv(&rx, "RBD recovery fence", WAIT, "pipelined write"),
            Ok(())
        );
        waiter.join().unwrap();
        activity.finish_writer_recovery(0);
        let admitted = refused
            .admit_pipelined()
            .ok()
            .expect("pipelined after recovery");
        assert_eq!(admitted.submission.ticket, Some(2));
        drop(admitted);
        activity.close_and_wait_operations();
    }

    #[cfg(all(feature = "experimental-aio", feature = "experimental-write"))]
    #[test]
    fn pipelined_admission_requires_prepared_ownership_and_admitted_prefix() {
        let activity = Arc::new(ImageActivity::default());
        // An earlier submission still waiting for admission keeps order.
        let earlier = activity.reserve_data_submission().unwrap();
        let behind = activity
            .reserve_data_submission()
            .unwrap()
            .admit_pipelined()
            .err()
            .expect("pipelined write passed an unadmitted submission");
        let earlier = earlier.admit_pipelined().ok().unwrap();
        let behind = behind.admit_pipelined().ok().unwrap();
        drop((earlier, behind));
        // An exclusive-lock gate without a prepared owner needs acquisition.
        let managed = Arc::new(crate::rados_context::ManagedOwner::default());
        managed.initialize_data_gate(true);
        *activity.managed.lock().unwrap() = Some(managed);
        let gated = activity.reserve_data_submission().unwrap();
        assert!(gated.admit_pipelined().is_err());
        assert_eq!(activity.lock().next_write, 2);
        activity.close_and_wait_operations();
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn owner_acquisition_block_holds_only_later_data_acquisition() {
        use std::{
            sync::mpsc,
            time::{Duration, Instant},
        };
        let activity = Arc::new(ImageActivity::default());
        let managed = Arc::new(crate::rados_context::ManagedOwner::default());
        managed.initialize_data_gate(true);
        *activity.managed.lock().unwrap() = Some(managed);
        // A DATA write sequenced before the blocker is not held: the
        // blocker's in-order admission waits for it (no deadlock).
        let earlier = activity.reserve_data_submission().unwrap();
        let reserving = Arc::clone(&activity);
        let blocker =
            std::thread::spawn(move || reserving.reserve_write_blocking_owner_acquisition());
        let deadline = Instant::now() + Duration::from_secs(5);
        while activity.lock().owner_acquisition_blocks.is_empty() {
            assert!(Instant::now() < deadline, "blocker never reserved");
            std::thread::yield_now();
        }
        assert_eq!(
            earlier.admit_data(|| Err(-libc::EINVAL)).err(),
            Some(-libc::EINVAL)
        );
        let block = blocker.join().unwrap().unwrap();
        // A later write that needs an acquisition waits, not reaches validation.
        let entered = Arc::clone(&activity);
        let (tx, rx) = mpsc::channel();
        let writer = std::thread::spawn(move || {
            let result = entered.reserve_data_submission().unwrap().admit_data(|| {
                tx.send(()).unwrap();
                Err(-libc::EINVAL)
            });
            result.err()
        });
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
        drop(block);
        recv(&rx, "RBD write resumption", WAIT, "blocker retired");
        assert_eq!(writer.join().unwrap(), Some(-libc::EINVAL));
        assert!(activity.lock().owner_acquisition_blocks.is_empty());
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn standard_data_refuses_during_manual_work_and_user_flush_first_drains_its_prefix() {
        use std::{sync::mpsc, time::Duration};
        let activity = Arc::new(ImageActivity::default());
        let prior = activity.reserve_write().unwrap();
        assert_eq!(activity.begin_writer_recovery().unwrap(), 1);
        let managed = Arc::new(crate::rados_context::ManagedOwner::default());
        managed.initialize_data_gate(true);
        *activity.managed.lock().unwrap() = Some(managed);
        let entered = Arc::clone(&activity);
        let (tx, rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let invalid = entered
                .reserve_write_submission(false)
                .unwrap()
                .admit_data(|| {
                    // Validation must run without the activity mutex held.
                    assert_eq!(entered.lock().next_write, 1);
                    Err(-libc::EINVAL)
                })
                .err();
            let denied = entered
                .reserve_write_submission(false)
                .unwrap()
                .admit_data(|| Ok(()))
                .err();
            tx.send((invalid, denied)).unwrap();
        });
        let results = rx.recv_timeout(Duration::from_secs(5));
        if results.is_err() {
            rustyrados::diag!(
                "WARNING TIMEOUT RBD Standard DATA refusal exceeded 5s (manual work unit)"
            );
            activity.finish_writer_recovery(0);
            drop(prior);
            worker.join().unwrap();
            panic!("DATA waited for manual acquisition");
        }
        worker.join().unwrap();
        assert_eq!(results.unwrap(), (Some(-libc::EINVAL), Some(-libc::EROFS)));
        assert_eq!(activity.lock().next_write, 1);
        let (flush, fence) = activity.reserve_flush().unwrap();
        assert_eq!(fence, 3);
        let waiting = Arc::clone(&activity);
        let (tx, rx) = mpsc::channel();
        let waiter = std::thread::spawn(move || tx.send(waiting.wait_user_flush(fence)).unwrap());
        assert_eq!(activity.lock().completed_submission, 0);
        assert!(rx.try_recv().is_err());
        drop(prior);
        let flushed = rx.recv_timeout(Duration::from_secs(5));
        if flushed.is_err() {
            rustyrados::diag!(
                "WARNING TIMEOUT RBD Standard USER flush refusal exceeded 5s (manual work unit)"
            );
            activity.finish_writer_recovery(0);
            waiter.join().unwrap();
            panic!("USER flush waited for manual acquisition after its DATA prefix");
        }
        waiter.join().unwrap();
        assert_eq!(flushed.unwrap(), Err(-libc::EROFS));
        activity.finish_writer_recovery(0);
        // Administrative ownership is a separate path, unaffected by the
        // Standard DATA refusal on the same unowned image.
        drop(activity.reserve_write().unwrap());
        drop(flush);
        activity.close_and_wait_operations();
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn later_started_aio_worker_cannot_overtake_earlier_submission() {
        use std::sync::mpsc;
        let activity = Arc::new(ImageActivity::default());
        let first = activity.reserve_write_submission(false).unwrap();
        let second = activity.reserve_write_submission(false).unwrap();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (tx, rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            entered_tx.send(()).unwrap();
            let permit = second.admit().unwrap();
            tx.send(permit.submission.ticket).unwrap();
        });
        entered_rx.recv().unwrap();
        assert!(rx.try_recv().is_err());
        assert_eq!(activity.lock().next_write, 0);
        let first = first.admit().unwrap();
        assert_eq!(first.submission.ticket, Some(1));
        let ticket = recv(&rx, "RBD AIO admission", WAIT, "submission order");
        assert_eq!(ticket, Some(2));
        worker.join().unwrap();
        drop(first);
        activity.close_and_wait_operations();
    }

    #[cfg(all(feature = "experimental-aio", feature = "experimental-write"))]
    #[test]
    fn local_updates_only_stop_at_committed_not_provisional_close() {
        unsafe extern "C" fn unused_callback(_: *mut c_void) {}
        let activity = Arc::new(ImageActivity::default());
        let updates = ImageUpdates::new(0).unwrap();
        let weak = Arc::downgrade(&activity);
        updates
            .bind_close_check(Arc::new(move || {
                weak.upgrade()
                    .is_none_or(|activity| activity.image_close_committed())
            }))
            .unwrap();
        activity.mark_closing().unwrap();
        assert_eq!(updates.publish_update(), 0);
        assert_eq!(updates.generation(), 1);
        activity.cancel_close();
        activity.close_and_wait_operations();
        assert_eq!(updates.publish_update(), -libc::ESHUTDOWN);
        assert_eq!(updates.generation(), 1);
        assert!(
            matches!(updates.register(unused_callback, ptr::null_mut()), Err(status) if status == -libc::ESHUTDOWN)
        );
        assert_eq!(updates.close(), 0);
    }

    #[cfg(all(feature = "experimental-aio", feature = "experimental-write"))]
    #[test]
    fn accepted_data_publication_survives_close_until_its_pin_drains() {
        let activity = Arc::new(ImageActivity::default());
        let updates = ImageUpdates::new(0).unwrap();
        let weak = Arc::downgrade(&activity);
        updates
            .bind_close_check(Arc::new(move || {
                weak.upgrade()
                    .is_none_or(|activity| activity.image_close_committed())
            }))
            .unwrap();
        let accepted = activity.reserve_data_submission().unwrap().admit().unwrap();
        let closing = Arc::clone(&activity);
        let close_thread = std::thread::spawn(move || closing.close_and_wait_operations());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !activity.image_close_committed() {
            assert!(
                std::time::Instant::now() < deadline,
                "close did not commit while accepted DATA remained pinned"
            );
            std::thread::yield_now();
        }

        assert_eq!(updates.publish_update(), -libc::ESHUTDOWN);
        assert_eq!(updates.publish_accepted_update(), 0);
        assert_eq!(updates.generation(), 1);

        drop(accepted);
        close_thread.join().unwrap();
        assert_eq!(updates.close(), 0);
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn recovery_waiter_is_pinned_without_a_ticket_and_close_drains_it() {
        use std::sync::mpsc;
        let activity = Arc::new(ImageActivity::default());
        assert_eq!(activity.begin_writer_recovery().unwrap(), 0);
        let waiting = Arc::clone(&activity);
        let (done_tx, done_rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            let result = waiting.reserve_write();
            done_tx
                .send(matches!(result, Err(status) if status == -libc::ESHUTDOWN))
                .unwrap();
        });
        deadline::testkit::wait("blocked writer admission pin", WAIT, "close test", || {
            let state = activity.lock();
            state.pending == 1 && {
                assert_eq!(state.next_write, 0);
                true
            }
        });
        activity.close_and_wait_operations();
        assert_eq!(activity.lock().pending, 0);
        assert!(recv(&done_rx, "blocked writer close exit", WAIT, "close"));
        thread.join().unwrap();
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn selected_snapshot_metadata_repair_is_serial_without_admitting_data_writes() {
        let activity = Arc::new(ImageActivity::default());
        activity.select_snapshot_after_writes();
        assert!(matches!(activity.reserve_write(), Err(status) if status == -libc::EROFS));
        let metadata = activity.reserve_snapshot_metadata_write().unwrap();
        metadata.wait_turn();
        let (flush, fence) = activity.reserve_flush().unwrap();
        assert_eq!(fence, metadata.submission.sequence);
        assert!(matches!(activity.reserve_write(), Err(status) if status == -libc::EROFS));
        drop(metadata);
        activity.wait_submission_fence(fence);
        drop(flush);
        activity.select_head();
        let data = activity.reserve_write().unwrap();
        data.wait_turn();
        drop(data);
        activity.close_and_wait_operations();
        assert!(
            matches!(activity.reserve_snapshot_metadata_write(), Err(status) if status == -libc::ESHUTDOWN)
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn later_write_waits_for_earlier_admission() {
        use std::sync::mpsc;

        let activity = Arc::new(ImageActivity::default());
        let first = activity.reserve_write().expect("first write admitted");
        let second = activity.reserve_write().expect("second write admitted");
        let (started_tx, started_rx) = mpsc::channel();
        let (entered_tx, entered_rx) = mpsc::channel();
        let waiter = std::thread::spawn(move || {
            started_tx.send(()).expect("waiter started");
            second.wait_turn();
            entered_tx.send(()).expect("second write entered");
        });
        started_rx.recv().expect("waiter started");
        assert!(matches!(
            entered_rx.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        drop(first);
        recv(&entered_rx, "RBD write turn", SHORT, "earlier admission");
        waiter.join().expect("write waiter");
        activity.close_and_wait_operations();
    }

    #[cfg(feature = "experimental-aio")]
    #[test]
    fn close_waits_for_accepted_read_callback_and_allows_its_continuation() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let activity = Arc::new(ImageActivity::default());
        let read = activity.reserve().expect("read accepted");
        activity.mark_closing().expect("close accepted");
        assert!(matches!(activity.reserve(), Err(error) if error == -libc::ESHUTDOWN));
        let continuation = read.retain().expect("accepted read can continue");
        let closed = Arc::new(AtomicBool::new(false));
        let waiter = {
            let activity = Arc::clone(&activity);
            let closed = Arc::clone(&closed);
            std::thread::spawn(move || {
                activity.close_and_wait_operations();
                closed.store(true, Ordering::Release);
            })
        };
        drop(continuation);
        assert!(!closed.load(Ordering::Acquire));
        drop(read);
        waiter.join().expect("close waiter");
        assert!(closed.load(Ordering::Acquire));
    }

    #[cfg(feature = "experimental-aio")]
    #[test]
    fn close_does_not_wait_for_a_running_user_callback() {
        let activity = Arc::new(ImageActivity::default());
        let mut operation = activity.reserve().expect("operation accepted");
        let callback = activity.reserve_callback().expect("callback accepted");
        // The operation finished; only the user callback is still running.
        operation.release();
        // A close waits for the operations, not for the callbacks. A callback
        // that closes its own image would deadlock otherwise.
        activity.close_and_wait_operations();
        assert!(matches!(
            activity.reserve(),
            Err(error) if error == -libc::ESHUTDOWN
        ));
        drop(callback);
    }

    #[cfg(feature = "experimental-aio")]
    #[test]
    fn the_last_callback_drops_the_deferred_image_owner() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let activity = Arc::new(ImageActivity::default());
        let callback = activity.reserve_callback().expect("callback accepted");
        let dropped = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&dropped);
        activity.release_owner(Box::new(move || flag.store(true, Ordering::Release)));
        // The owner waits for the callback that still runs against the image.
        assert!(!dropped.load(Ordering::Acquire));
        drop(callback);
        assert!(dropped.load(Ordering::Acquire));
    }

    #[cfg(all(feature = "experimental-aio", feature = "experimental-write"))]
    #[test]
    fn provisional_close_restarts_forwarded_requests_before_waiting_and_keeps_table_reusable() {
        let activity = Arc::new(ImageActivity::default());
        let requests = Arc::new(rustyrbd::AdminRequests::new(rustyrbd::LockClientId {
            instance: 3,
            watch_cookie: 5,
        }));
        *activity
            .admin_requests
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(Arc::clone(&requests));
        let now = std::time::Instant::now();
        let first = requests
            .register(1, now, std::time::Duration::from_secs(30))
            .unwrap();
        activity.mark_closing().unwrap();
        assert_eq!(first.result(), Some(rustyrbd::ADMIN_REQUEST_RESTART));
        activity.cancel_close();

        let second = requests
            .register(
                2,
                std::time::Instant::now(),
                std::time::Duration::from_secs(30),
            )
            .unwrap();
        activity.close_and_wait_operations();
        assert_eq!(second.result(), Some(rustyrbd::ADMIN_REQUEST_RESTART));
    }

    #[cfg(feature = "experimental-aio")]
    #[test]
    fn an_owner_without_a_pending_callback_is_dropped_at_once() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let activity = Arc::new(ImageActivity::default());
        let dropped = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&dropped);
        activity.release_owner(Box::new(move || flag.store(true, Ordering::Release)));
        assert!(dropped.load(Ordering::Acquire));
    }

    #[test]
    fn rejected_sync_open_preserves_output_handle_slot() {
        let sentinel = ptr::dangling_mut::<u8>().cast::<c_void>();
        let mut image = sentinel;
        assert_eq!(
            unsafe {
                rbd_open_read_only(ptr::null_mut(), c"disk".as_ptr(), &mut image, ptr::null())
            },
            -libc::EINVAL
        );
        assert_eq!(image, sentinel);
        assert_eq!(
            unsafe {
                rbd_open_by_id_read_only(
                    ptr::null_mut(),
                    c"image1".as_ptr(),
                    &mut image,
                    c"snap1".as_ptr(),
                )
            },
            -libc::EINVAL
        );
        assert_eq!(image, sentinel);
        assert_eq!(unsafe { rbd_close(ptr::null_mut()) }, -libc::EINVAL);
        assert_eq!(
            unsafe { rbd_get_size(ptr::null_mut(), ptr::null_mut()) },
            -libc::EINVAL
        );
    }
}
