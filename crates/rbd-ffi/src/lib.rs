// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Ceph 21.2.0 librbd C application ABI. The default feature set
//! (`experimental-aio`, `experimental-write`) is the shipped API; reduced
//! builds (`--no-default-features`) are tested but not shipped. Behavioral
//! qualification is tracked by the open-issues inventory.
#![deny(clippy::print_stderr, clippy::print_stdout)]
#![cfg_attr(test, allow(clippy::print_stderr, clippy::print_stdout))]

use std::ffi::c_int;

/// Linux `ERESTART`: librbd reports an ownership restart with this errno. The C ABI carries Linux errno values on every
/// host (Ceph wire errnos are Linux), so it is defined here instead of `libc::ERESTART`, which exists only on Linux.
#[cfg(feature = "experimental-write")]
pub(crate) const ERESTART: i32 = 85;

#[cfg(feature = "experimental-aio")]
mod aio_completion;
#[cfg(feature = "experimental-aio")]
mod aio_dispatch;
#[cfg(feature = "experimental-aio")]
mod aio_lifecycle;
#[cfg(feature = "experimental-write")]
mod clone_copy_api;
#[cfg(feature = "experimental-write")]
mod create_api;
/// librbd.hpp C++ ABI (feature `librbd-cxx`, `rados` profile).
#[cfg(feature = "librbd-cxx")]
pub mod cxx;
#[cfg(feature = "experimental-open")]
mod feature_api;
#[cfg(feature = "experimental-write")]
mod flat_writer;
#[cfg(feature = "experimental-write")]
mod image_owner;
#[cfg(feature = "experimental-write")]
mod metadata_lifecycle;
#[cfg(feature = "experimental-write")]
mod migration_api;
#[cfg(feature = "experimental-write")]
mod migration_import;
#[cfg(feature = "experimental-write")]
mod migration_stop;
/// Test harness for batched object-map transitions (adr 0532 am. 2).
#[cfg(all(test, feature = "experimental-write"))]
mod object_map_batch;
#[cfg(all(feature = "experimental-aio", feature = "experimental-write"))]
mod pipelined_write;
#[cfg(all(feature = "experimental-aio", feature = "experimental-write"))]
mod serial_worker;
#[cfg(feature = "experimental-write")]
mod snapshot_remove;
#[cfg(any(feature = "experimental-open", test))]
mod waiter_condvar;
#[cfg(feature = "experimental-write")]
mod writer_recovery;
#[cfg(feature = "experimental-write")]
pub use clone_copy_api::{
    rbd_clone, rbd_clone2, rbd_clone3, rbd_clone4, rbd_copy, rbd_copy_with_progress,
    rbd_copy_with_progress2, rbd_copy_with_progress3, rbd_copy_with_progress4, rbd_copy2,
    rbd_copy3, rbd_copy4, rbd_deep_copy, rbd_deep_copy_with_progress,
};
#[cfg(feature = "experimental-write")]
pub use create_api::{rbd_create, rbd_create2, rbd_create3, rbd_create4};
#[cfg(feature = "experimental-open")]
pub use feature_api::{rbd_features_from_string, rbd_features_to_string};
#[cfg(feature = "experimental-write")]
pub use migration_api::{
    MigrationRecovery, RbdImageMigrationStatus, migration_recover, migration_recovery_state,
    rbd_migration_abort, rbd_migration_abort_with_progress, rbd_migration_commit,
    rbd_migration_commit_with_progress, rbd_migration_execute, rbd_migration_execute_with_progress,
    rbd_migration_prepare, rbd_migration_prepare_import, rbd_migration_status,
    rbd_migration_status_cleanup,
};
#[cfg(feature = "experimental-open")]
mod image_api;
#[cfg(feature = "experimental-open")]
mod image_options;
#[cfg(feature = "experimental-write")]
mod journal_io;
/// Journal owner-session wiring (journaling S7); internal, exposed only so
/// the `DataGrant` compile-fail doctest can name it.
#[cfg(feature = "experimental-write")]
#[doc(hidden)]
pub mod journal_session;
#[cfg(feature = "experimental-open")]
mod list_api;
#[cfg(feature = "experimental-open")]
mod parent_read;
#[cfg(feature = "experimental-write")]
pub use flat_writer::FlatImageWriter;
#[cfg(feature = "experimental-open")]
pub use image_options::{
    rbd_image_options_clear, rbd_image_options_create, rbd_image_options_destroy,
    rbd_image_options_get_string, rbd_image_options_get_uint64, rbd_image_options_is_empty,
    rbd_image_options_is_set, rbd_image_options_set_string, rbd_image_options_set_uint64,
    rbd_image_options_unset,
};
#[cfg(feature = "experimental-open")]
pub use list_api::{
    RbdImageSpec, rbd_image_spec_cleanup, rbd_image_spec_list_cleanup, rbd_list, rbd_list2,
};
pub mod rados_context;
#[cfg(feature = "experimental-aio")]
pub use aio_completion::{
    rbd_aio_close, rbd_aio_create_completion, rbd_aio_get_arg, rbd_aio_get_return_value,
    rbd_aio_is_complete, rbd_aio_open_by_id_read_only, rbd_aio_open_read_only, rbd_aio_release,
    rbd_aio_wait_for_complete,
};
#[cfg(all(feature = "experimental-aio", feature = "experimental-write"))]
pub use aio_completion::{rbd_aio_open, rbd_aio_open_by_id};
#[cfg(feature = "experimental-open")]
pub use image_api::rbd_get_migration_source_spec;
#[cfg(feature = "experimental-open")]
pub use image_api::rbd_invalidate_cache;
#[cfg(feature = "experimental-open")]
pub use image_api::rbd_list_lockers;
#[cfg(feature = "experimental-open")]
pub use image_api::rbd_mirror_site_name_get;
#[cfg(feature = "experimental-write")]
pub use image_api::rbd_mirror_site_name_set;
#[cfg(feature = "experimental-write")]
pub use image_api::rbd_rebuild_object_map;
#[cfg(feature = "experimental-write")]
pub use image_api::rbd_rename;
#[cfg(feature = "experimental-open")]
pub use image_api::{
    RbdChildInfo, RbdGroupInfo, RbdLinkedImageSpec, RbdSnapSpec, rbd_get_group, rbd_get_parent,
    rbd_get_parent_info, rbd_get_parent_info2, rbd_group_info_cleanup,
    rbd_linked_image_spec_cleanup, rbd_linked_image_spec_list_cleanup, rbd_list_child_cleanup,
    rbd_list_children, rbd_list_children_cleanup, rbd_list_children2, rbd_list_children3,
    rbd_list_descendants, rbd_snap_spec_cleanup,
};
#[cfg(feature = "experimental-open")]
pub use image_api::{
    RbdGroupImageSnapInfo, RbdGroupSnapInfo, RbdGroupSnapInfo2, rbd_group_snap_get_info,
    rbd_group_snap_get_info_cleanup, rbd_group_snap_list, rbd_group_snap_list_cleanup,
    rbd_group_snap_list2, rbd_group_snap_list2_cleanup,
};
#[cfg(feature = "experimental-open")]
pub use image_api::{
    RbdImageInfo, rbd_close, rbd_get_access_timestamp, rbd_get_block_name_prefix,
    rbd_get_create_timestamp, rbd_get_data_pool_id, rbd_get_features, rbd_get_flags, rbd_get_id,
    rbd_get_modify_timestamp, rbd_get_name, rbd_get_old_format, rbd_get_op_features,
    rbd_get_overlap, rbd_get_size, rbd_get_stripe_count, rbd_get_stripe_unit,
    rbd_open_by_id_read_only, rbd_open_read_only, rbd_read, rbd_read_iterate, rbd_read_iterate2,
    rbd_read2, rbd_stat,
};
#[cfg(feature = "experimental-open")]
pub use image_api::{
    RbdMirrorImageGlobalStatus, RbdMirrorImageInfo, RbdMirrorImageSiteStatus,
    rbd_mirror_image_get_global_status, rbd_mirror_image_global_status_cleanup,
    rbd_mirror_image_global_status_list, rbd_mirror_image_global_status_list_cleanup,
};
#[cfg(feature = "experimental-open")]
pub use image_api::{
    RbdMirrorImageStatus, rbd_mirror_image_get_status, rbd_mirror_image_status_list,
    rbd_mirror_image_status_list_cleanup,
};
#[cfg(feature = "experimental-open")]
pub use image_api::{
    RbdMirrorPeer, RbdMirrorPeerSite, rbd_mirror_mode_get, rbd_mirror_peer_list,
    rbd_mirror_peer_list_cleanup, rbd_mirror_peer_site_list, rbd_mirror_peer_site_list_cleanup,
    rbd_mirror_remote_namespace_get, rbd_mirror_uuid_get,
};
#[cfg(feature = "experimental-open")]
pub use image_api::{
    RbdSnapInfo, rbd_snap_exists, rbd_snap_get_id, rbd_snap_get_name, rbd_snap_get_timestamp,
    rbd_snap_list, rbd_snap_list_end,
};
#[cfg(feature = "experimental-open")]
pub use image_api::{
    RbdTrashImageInfo, rbd_trash_get, rbd_trash_get_cleanup, rbd_trash_list, rbd_trash_list_cleanup,
};
#[cfg(all(feature = "experimental-write", feature = "experimental-aio"))]
pub use image_api::{
    rbd_aio_flush, rbd_aio_write, rbd_aio_write_with_crc32c, rbd_aio_write2, rbd_aio_writev,
};
#[cfg(all(feature = "experimental-aio", feature = "experimental-write"))]
pub use image_api::{
    rbd_aio_mirror_image_create_snapshot, rbd_aio_mirror_image_demote, rbd_aio_mirror_image_promote,
};
#[cfg(feature = "experimental-aio")]
pub use image_api::{
    rbd_aio_mirror_image_get_global_status, rbd_aio_mirror_image_get_info,
    rbd_aio_mirror_image_get_mode, rbd_aio_mirror_image_get_status,
};
#[cfg(feature = "experimental-aio")]
pub use image_api::{rbd_aio_read, rbd_aio_read2, rbd_aio_readv};
#[cfg(feature = "experimental-write")]
pub use image_api::{
    rbd_break_lock, rbd_is_exclusive_lock_owner, rbd_lock_acquire, rbd_lock_break,
    rbd_lock_get_owners, rbd_lock_get_owners_cleanup, rbd_lock_release, rbd_update_features,
};
#[cfg(feature = "experimental-open")]
pub use image_api::{
    rbd_config_image_list, rbd_config_image_list_cleanup, rbd_config_pool_list,
    rbd_config_pool_list_cleanup,
};
#[cfg(feature = "experimental-open")]
pub use image_api::{rbd_diff_iterate, rbd_diff_iterate2, rbd_diff_iterate3};
#[cfg(feature = "experimental-write")]
pub use image_api::{rbd_encryption_format, rbd_encryption_load, rbd_encryption_load2};
#[cfg(feature = "experimental-write")]
pub use image_api::{rbd_flatten, rbd_flatten_with_progress};
#[cfg(feature = "experimental-write")]
pub use image_api::{
    rbd_flush, rbd_open, rbd_open_by_id, rbd_resize, rbd_resize_with_progress, rbd_resize2,
    rbd_write, rbd_write2,
};
#[cfg(feature = "experimental-write")]
pub use image_api::{
    rbd_group_create, rbd_group_get_id, rbd_group_image_add, rbd_group_image_list,
    rbd_group_image_list_cleanup, rbd_group_image_remove, rbd_group_image_remove_by_id,
    rbd_group_list, rbd_group_remove, rbd_group_rename,
};
#[cfg(feature = "experimental-write")]
pub use image_api::{
    rbd_group_snap_create, rbd_group_snap_create2, rbd_group_snap_remove, rbd_group_snap_rename,
    rbd_group_snap_rollback, rbd_group_snap_rollback_with_progress,
};
#[cfg(feature = "experimental-write")]
pub use image_api::{rbd_lock_exclusive, rbd_lock_shared, rbd_unlock};
#[cfg(feature = "experimental-write")]
pub use image_api::{rbd_metadata_get, rbd_metadata_list, rbd_metadata_remove, rbd_metadata_set};
#[cfg(feature = "experimental-write")]
pub use image_api::{
    rbd_mirror_image_create_snapshot, rbd_mirror_image_create_snapshot2, rbd_mirror_image_demote,
    rbd_mirror_image_disable, rbd_mirror_image_enable, rbd_mirror_image_enable2,
    rbd_mirror_image_promote,
};
#[cfg(feature = "experimental-open")]
pub use image_api::{
    rbd_mirror_image_get_info, rbd_mirror_image_get_info_cleanup, rbd_mirror_image_get_instance_id,
    rbd_mirror_image_get_mode, rbd_mirror_image_info_list, rbd_mirror_image_info_list_cleanup,
    rbd_mirror_image_instance_id_list, rbd_mirror_image_instance_id_list_cleanup,
    rbd_mirror_image_status_summary,
};
#[cfg(feature = "experimental-write")]
pub use image_api::{
    rbd_mirror_mode_set, rbd_mirror_peer_add, rbd_mirror_peer_remove, rbd_mirror_peer_set_client,
    rbd_mirror_peer_set_cluster, rbd_mirror_peer_site_add, rbd_mirror_peer_site_remove,
    rbd_mirror_peer_site_set_client_name, rbd_mirror_peer_site_set_direction,
    rbd_mirror_peer_site_set_name, rbd_mirror_remote_namespace_set,
};
#[cfg(feature = "experimental-open")]
pub use image_api::{rbd_mirror_peer_get_attributes, rbd_mirror_peer_site_get_attributes};
#[cfg(feature = "experimental-write")]
pub use image_api::{rbd_mirror_peer_set_attributes, rbd_mirror_peer_site_set_attributes};
#[cfg(feature = "experimental-write")]
pub use image_api::{rbd_namespace_create, rbd_namespace_remove};
#[cfg(feature = "experimental-open")]
pub use image_api::{rbd_namespace_exists, rbd_namespace_list};
#[cfg(feature = "experimental-open")]
pub use image_api::{
    rbd_poll_io_events, rbd_quiesce_complete, rbd_quiesce_unwatch, rbd_quiesce_watch,
    rbd_set_image_notification,
};
#[cfg(feature = "experimental-write")]
pub use image_api::{
    rbd_pool_init, rbd_pool_stats_create, rbd_pool_stats_destroy, rbd_pool_stats_get,
    rbd_pool_stats_option_add_uint64,
};
#[cfg(feature = "experimental-open")]
pub use image_api::{rbd_pool_metadata_get, rbd_pool_metadata_list};
#[cfg(feature = "experimental-write")]
pub use image_api::{rbd_pool_metadata_remove, rbd_pool_metadata_set};
#[cfg(feature = "experimental-write")]
pub use image_api::{rbd_remove, rbd_remove_with_progress};
#[cfg(feature = "experimental-write")]
pub use image_api::{
    rbd_snap_create, rbd_snap_create2, rbd_snap_is_protected, rbd_snap_protect, rbd_snap_remove,
    rbd_snap_remove2, rbd_snap_rename, rbd_snap_unprotect,
};
#[cfg(feature = "experimental-write")]
pub use image_api::{rbd_snap_get_limit, rbd_snap_set_limit};
#[cfg(feature = "experimental-open")]
pub use image_api::{rbd_snap_set, rbd_snap_set_by_id};
#[cfg(feature = "experimental-write")]
pub use image_api::{rbd_sparsify, rbd_sparsify_with_progress};
#[cfg(feature = "experimental-write")]
pub use image_api::{
    rbd_trash_move, rbd_trash_purge, rbd_trash_purge_with_progress, rbd_trash_remove,
    rbd_trash_remove_with_progress, rbd_trash_restore,
};
#[cfg(feature = "experimental-open")]
pub use image_api::{rbd_update_unwatch, rbd_update_watch};

/// Report the pinned public librbd API version (1.21.0).
///
/// # Safety
/// Every non-null output pointer must be valid for one writable `c_int`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_version(major: *mut c_int, minor: *mut c_int, extra: *mut c_int) {
    if !major.is_null() {
        unsafe { major.write(1) };
    }
    if !minor.is_null() {
        unsafe { minor.write(21) };
    }
    if !extra.is_null() {
        unsafe { extra.write(0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_matches_pinned_public_header() {
        let (mut major, mut minor, mut extra) = (-1, -1, -1);
        unsafe { rbd_version(&mut major, &mut minor, &mut extra) };
        assert_eq!((major, minor, extra), (1, 21, 0));
        unsafe { rbd_version(std::ptr::null_mut(), &mut minor, std::ptr::null_mut()) };
        assert_eq!(minor, 21);
    }
}
