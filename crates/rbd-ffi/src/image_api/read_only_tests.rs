// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The NON_PRIMARY read-only gate matrix (WP-4 B, WP-8 S1/R2-02).
//!
//! One image-level read-only state (`ImageHandle::read_only`, backed by the
//! writer's NON_PRIMARY derivation) gates every mutating entry point at its
//! stock position (image-removal-lifecycle.md "Public operations on a
//! NON_PRIMARY handle"). The fake provider serves a format-2 head whose feature
//! word the test controls, so the same tests cover the open state, the demote
//! and promote refreshes and the USER read-only handle.

use super::test_image;
use super::*;
use crate::rados_context::non_primary_fake;
use std::ffi::{c_int, c_void};

const FEATURE_EXCLUSIVE_LOCK: u64 = 1 << 2;
const FEATURE_OBJECT_MAP: u64 = 1 << 3;
const FEATURE_FAST_DIFF: u64 = 1 << 4;
const FEATURE_NON_PRIMARY: u64 = 1 << 10;
/// A demoted (non-primary) snapshot-mode mirror image.
const DEMOTED: u64 =
    FEATURE_EXCLUSIVE_LOCK | FEATURE_OBJECT_MAP | FEATURE_FAST_DIFF | FEATURE_NON_PRIMARY;
/// The same image after a successful promote.
const PROMOTED: u64 = FEATURE_EXCLUSIVE_LOCK | FEATURE_OBJECT_MAP | FEATURE_FAST_DIFF;

const IMAGE_SIZE: u64 = non_primary_fake::IMAGE_SIZE;

fn non_primary_handle() -> Box<ImageHandle> {
    test_image::image(
        IMAGE_SIZE,
        0,
        Some(test_image::writer(IMAGE_SIZE, DEMOTED)),
        DEMOTED,
    )
}

/// Class methods that mutate the header or the object map; a read-only row
/// must issue none of them.
fn is_mutation(method: &[u8]) -> bool {
    method.starts_with(b"lock")
        || method.starts_with(b"object_map")
        || method.starts_with(b"snap")
        || method.starts_with(b"set_")
        || method == b"metadata_set"
        || method == b"metadata_remove"
        || method == b"resize"
        || method == b"remove_child"
        || method == b"child_detach"
        || method == b"rename_image"
}

fn assert_no_mutation(context: &str) {
    assert!(
        non_primary_fake::object_writes().is_empty(),
        "{context}: a read-only row issued an object write"
    );
    let mutating: Vec<_> = non_primary_fake::class_calls()
        .into_iter()
        .filter(|(_, method)| is_mutation(method))
        .collect();
    assert!(
        mutating.is_empty(),
        "{context}: a read-only row issued a class mutation: {mutating:?}"
    );
}

#[test]
fn a_non_primary_writer_admits_the_open_and_derives_read_only() {
    let writer = test_image::writer(IMAGE_SIZE, DEMOTED);
    let writer = writer.lock().unwrap();
    assert!(writer.read_only(), "NON_PRIMARY makes the handle read-only");
    assert!(
        !writer.has_exclusive_lock_feature(),
        "a read-only context creates no exclusive-lock state"
    );
    drop(writer);
    assert_no_mutation("open");
}

#[test]
fn the_data_paths_refuse_after_their_clip_checks() {
    let handle = non_primary_handle();
    let image = Box::into_raw(handle).cast::<c_void>();
    let buffer = [0u8; 8];
    let pattern = [0u8; 4];
    unsafe {
        // In-range requests: the writer admission returns -EROFS.
        assert_eq!(super::write::rbd_discard(image, 0, 8), -libc::EROFS);
        assert_eq!(
            super::write::rbd_write_zeroes(image, 0, 8, 0, 0),
            -libc::EROFS as isize
        );
        assert_eq!(
            super::write::rbd_writesame(image, 0, 8, pattern.as_ptr().cast(), 4, 0),
            -libc::EROFS as isize
        );
        let mut mismatch = 0u64;
        assert_eq!(
            super::write::rbd_compare_and_write(
                image,
                0,
                8,
                buffer.as_ptr().cast(),
                buffer.as_ptr().cast(),
                &mut mismatch,
                0,
            ),
            -libc::EROFS as isize
        );
        // Clipping errors precede the read-only refusal (gate table order).
        assert_eq!(
            super::write::rbd_discard(image, IMAGE_SIZE, 8),
            -libc::EINVAL
        );
        assert_eq!(
            super::write::rbd_write_zeroes(image, IMAGE_SIZE, 8, 0, 0),
            -libc::EINVAL as isize
        );
        assert_eq!(
            super::write::rbd_writesame(image, IMAGE_SIZE, 8, pattern.as_ptr().cast(), 4, 0),
            -libc::EINVAL as isize
        );
        // Flush is not gated.
        assert_eq!(super::rbd_flush(image), 0);
        // The AIO data entry points report the same errno through the
        // completion.
        #[cfg(feature = "experimental-aio")]
        {
            let mut completion = std::ptr::null_mut();
            assert_eq!(
                crate::rbd_aio_create_completion(std::ptr::null_mut(), None, &mut completion),
                0
            );
            assert_eq!(
                crate::rbd_aio_write(image, 0, 8, buffer.as_ptr().cast(), completion),
                0
            );
            assert_eq!(crate::rbd_aio_wait_for_complete(completion), 0);
            assert_eq!(
                crate::rbd_aio_get_return_value(completion),
                -libc::EROFS as isize
            );
            crate::rbd_aio_release(completion);
        }
        // The synchronous write runs through the same admission.
        assert_eq!(
            super::rbd_write(image, 0, 8, buffer.as_ptr().cast()),
            -libc::EROFS as isize
        );
        assert_eq!(
            super::rbd_write(image, IMAGE_SIZE, 8, buffer.as_ptr().cast()),
            -libc::EINVAL as isize
        );
        #[cfg(feature = "experimental-aio")]
        {
            let mut completion = std::ptr::null_mut();
            assert_eq!(
                crate::rbd_aio_create_completion(std::ptr::null_mut(), None, &mut completion),
                0
            );
            assert_eq!(super::write::rbd_aio_discard(image, 0, 8, completion), 0);
            assert_eq!(crate::rbd_aio_wait_for_complete(completion), 0);
            assert_eq!(
                crate::rbd_aio_get_return_value(completion),
                -libc::EROFS as isize
            );
            crate::rbd_aio_release(completion);
        }
        // A flush completion is not gated.
        #[cfg(feature = "experimental-aio")]
        {
            let mut completion = std::ptr::null_mut();
            assert_eq!(
                crate::rbd_aio_create_completion(std::ptr::null_mut(), None, &mut completion),
                0
            );
            assert_eq!(super::rbd_aio_flush(image, completion), 0);
            assert_eq!(crate::rbd_aio_wait_for_complete(completion), 0);
            assert_eq!(crate::rbd_aio_get_return_value(completion), 0);
            crate::rbd_aio_release(completion);
        }
        drop(Box::from_raw(image.cast::<ImageHandle>()));
    }
    assert_no_mutation("data paths");
}

#[test]
fn the_writer_data_entry_points_refuse_and_the_pipelined_path_never_admits() {
    let writer = test_image::writer(IMAGE_SIZE, DEMOTED);
    let mut writer = writer.lock().unwrap();
    assert_eq!(writer.write(0, &[0u8; 8]), Err(-libc::EROFS));
    assert_eq!(writer.write(IMAGE_SIZE, &[0u8; 8]), Err(-libc::EINVAL));
    assert_eq!(writer.sparse(0, 8, None), Err(-libc::EROFS));
    assert_eq!(writer.sparse(IMAGE_SIZE, 8, None), Err(-libc::EINVAL));
    assert_eq!(writer.writesame(0, 8, &[0u8; 4]), Err(-libc::EROFS));
    assert_eq!(
        writer.writesame(IMAGE_SIZE, 8, &[0u8; 4]),
        Err(-libc::EINVAL)
    );
    assert_eq!(
        writer.compare_and_write(0, &[0u8; 8], &[1u8; 8]),
        Err((-libc::EROFS, None))
    );
    #[cfg(feature = "experimental-aio")]
    assert!(
        writer.pipelined_write_permit(0, 8).is_none(),
        "a read-only image never admits a pipelined write"
    );
    drop(writer);
    assert_no_mutation("writer data entry points");
}

#[test]
fn the_gate_table_rows_return_the_stock_errno_without_a_mutation() {
    let handle = non_primary_handle();
    let image = Box::into_raw(handle).cast::<c_void>();
    let name = c"snap1".as_ptr();
    let key = c"key".as_ptr();
    let value = c"value".as_ptr();
    let owner = c"client.1234".as_ptr();
    let mut is_owner = -1;
    let mut lock_mode = 0;
    let mut owners = 0usize;
    let rows: Vec<(&str, c_int)> = unsafe {
        vec![
            ("rbd_resize", super::rbd_resize(image, 2 * IMAGE_SIZE)),
            ("rbd_flatten", super::rbd_flatten(image)),
            (
                "rbd_rebuild_object_map",
                super::rbd_rebuild_object_map(image, None, std::ptr::null_mut()),
            ),
            ("rbd_sparsify", super::rbd_sparsify(image, 4096)),
            ("rbd_snap_create", super::rbd_snap_create(image, name)),
            ("rbd_snap_remove", super::rbd_snap_remove(image, name)),
            (
                "rbd_snap_remove_by_id",
                super::snap_mutate::rbd_snap_remove_by_id(image, 1),
            ),
            (
                "rbd_snap_rename",
                super::rbd_snap_rename(image, name, c"snap2".as_ptr()),
            ),
            ("rbd_snap_protect", super::rbd_snap_protect(image, name)),
            ("rbd_snap_unprotect", super::rbd_snap_unprotect(image, name)),
            ("rbd_snap_set_limit", super::rbd_snap_set_limit(image, 10)),
            (
                "rbd_snap_rollback",
                super::snap_mutate::rbd_snap_rollback(image, name),
            ),
            (
                "rbd_update_features",
                super::rbd_update_features(image, FEATURE_EXCLUSIVE_LOCK, 1),
            ),
            (
                "rbd_metadata_set",
                super::rbd_metadata_set(image, key, value),
            ),
            (
                "rbd_metadata_remove",
                super::rbd_metadata_remove(image, key),
            ),
            ("rbd_lock_break", super::rbd_lock_break(image, 0, owner)),
            ("rbd_lock_acquire", super::rbd_lock_acquire(image, 0)),
            ("rbd_lock_release", super::rbd_lock_release(image)),
            (
                "rbd_lock_get_owners",
                super::rbd_lock_get_owners(
                    image,
                    &mut lock_mode,
                    std::ptr::null_mut(),
                    &mut owners,
                ),
            ),
            (
                "rbd_is_exclusive_lock_owner",
                super::rbd_is_exclusive_lock_owner(image, &mut is_owner),
            ),
            // Mirror role transitions are not gated on read_only.
            (
                "rbd_mirror_image_promote",
                super::rbd_mirror_image_promote(image, false),
            ),
            (
                "rbd_mirror_image_demote",
                super::rbd_mirror_image_demote(image),
            ),
        ]
    };
    let expected: Vec<(&str, c_int)> = vec![
        ("rbd_resize", -libc::EROFS),
        ("rbd_flatten", -libc::EROFS),
        ("rbd_rebuild_object_map", -libc::EROFS),
        ("rbd_sparsify", -libc::EROFS),
        ("rbd_snap_create", -libc::EROFS),
        // Stock resolves a snapshot NAME before the read-only gate: the fake
        // head lists no snapshot, so the lookup answers -ENOENT (the existing
        // name case is -EROFS; live gate `mirror-wp8-nonprimary`).
        ("rbd_snap_remove", -libc::ENOENT),
        ("rbd_snap_remove_by_id", -libc::EROFS),
        ("rbd_snap_rename", -libc::EROFS),
        ("rbd_snap_protect", -libc::EROFS),
        ("rbd_snap_unprotect", -libc::EROFS),
        ("rbd_snap_set_limit", -libc::EROFS),
        ("rbd_snap_rollback", -libc::EROFS),
        ("rbd_update_features", -libc::EROFS),
        ("rbd_metadata_set", -libc::EROFS),
        ("rbd_metadata_remove", -libc::EROFS),
        ("rbd_lock_break", -libc::EROFS),
        // No exclusive-lock object exists on a read-only handle.
        ("rbd_lock_acquire", -libc::EINVAL),
        ("rbd_lock_release", -libc::EINVAL),
        ("rbd_lock_get_owners", -libc::EINVAL),
        ("rbd_is_exclusive_lock_owner", 0),
        // The mirror gate runs after the record lookup, which the fake
        // provider answers with no record: the handle itself is accepted.
        ("rbd_mirror_image_promote", -libc::EINVAL),
        ("rbd_mirror_image_demote", -libc::EINVAL),
    ];
    assert_eq!(rows, expected);
    assert_eq!(
        is_owner, 0,
        "a read-only handle never reports lock ownership"
    );
    unsafe { drop(Box::from_raw(image.cast::<ImageHandle>())) };
    assert_no_mutation("gate table");
}

#[test]
fn the_rename_gate_runs_after_the_destination_check() {
    let handle = non_primary_handle();
    // The entry point's shared driver: destination-exists precedes this gate.
    let status = drive_forwardable_admin(
        &handle,
        |activity| activity.reserve_snapshot_metadata_write(),
        |writer| {
            writer.refresh()?;
            writer.refuse_read_only()
        },
        || Ok(()),
        AdminForwardSpec {
            operation: None,
            label: "image rename",
            admission: AdminOp::ImageRename,
            forward_if_features: 0,
            rebuild: false,
            disabled_journal_policy: false,
        },
        |_, _| {},
        |_, _| AdminLocal::Settled(0),
    );
    assert_eq!(status, -libc::EROFS);
    assert_no_mutation("image rename");
}

#[test]
fn a_demote_makes_the_handle_read_only_and_a_promote_makes_it_writable() {
    let writer = test_image::writer(IMAGE_SIZE, DEMOTED);
    assert!(writer.lock().unwrap().read_only());
    // Promote: the feature disappears, the next refresh is writable and the
    // next write acquires ownership lazily instead of refusing.
    non_primary_fake::set_features(PROMOTED);
    {
        let mut writer = writer.lock().unwrap();
        writer
            .for_test_deliver_notification()
            .expect("refresh after promote");
        assert!(!writer.read_only());
        assert!(writer.has_exclusive_lock_feature());
        let status = writer.write(0, &[0u8; 8]);
        assert_ne!(
            status,
            Err(-libc::EROFS),
            "a promoted handle no longer refuses DATA"
        );
    }
    // Demote: the feature returns and the same handle refuses again.
    non_primary_fake::set_features(DEMOTED);
    {
        let mut writer = writer.lock().unwrap();
        writer
            .for_test_deliver_notification()
            .expect("refresh after demote");
        assert!(writer.read_only());
        assert!(!writer.has_exclusive_lock_feature());
        assert_eq!(writer.write(0, &[0u8; 8]), Err(-libc::EROFS));
    }
}

#[test]
fn a_user_read_only_handle_never_flips() {
    let handle = test_image::image(IMAGE_SIZE, 0, None, PROMOTED);
    assert!(handle.read_only());
    let image = Box::into_raw(handle).cast::<c_void>();
    unsafe {
        assert_eq!(
            super::rbd_snap_create(image, c"snap1".as_ptr()),
            -libc::EROFS
        );
        assert_eq!(super::rbd_resize(image, 2 * IMAGE_SIZE), -libc::EROFS);
        assert_eq!(super::rbd_lock_acquire(image, 0), -libc::EINVAL);
        drop(Box::from_raw(image.cast::<ImageHandle>()));
    }
}

#[test]
fn the_mirror_transition_clears_and_restores_the_read_only_mask() {
    let writer = test_image::writer(IMAGE_SIZE, DEMOTED);
    let mut guard = writer.lock().unwrap();
    guard.begin_mirror_transition().expect("transition entry");
    assert!(!guard.read_only(), "the transition runs on a writable view");
    assert!(guard.has_exclusive_lock_feature());
    guard.end_mirror_transition();
    assert!(guard.read_only(), "the demoted image stays read-only");
    drop(guard);

    non_primary_fake::set_features(PROMOTED);
    let mut guard = writer.lock().unwrap();
    guard
        .for_test_deliver_notification()
        .expect("refresh after promote");
    guard.begin_mirror_transition().expect("transition entry");
    guard.end_mirror_transition();
    assert!(!guard.read_only(), "a promoted image stays writable");
}
